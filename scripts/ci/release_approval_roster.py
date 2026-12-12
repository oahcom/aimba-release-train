#!/usr/bin/env python3
"""Deterministic Stage 1 Impacted Owner Roster rendering and Fail-Closed guards.

Extracted from `scripts/ci/release_approval.py` to keep both modules concise and
well below the 1,000-line maintainability cap.

Production Stage 1 invocations omit `prior_module_approvals` (and `owner_statuses`)
by default so that `expected_prompt_sha256` remains order-independent across
Stage 1 owners and Anti-Bias independent review isolation is preserved.
"""

from __future__ import annotations

import sys
import unicodedata
from typing import Any, Mapping, Protocol, Sequence

_mod = sys.modules.setdefault("release_approval_roster", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_approval_roster") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_approval_roster"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_approval_roster"):
        _scripts_ci_pkg.release_approval_roster = sys.modules["scripts.ci.release_approval_roster"]

ALLOWED_ROSTER_STATUSES = frozenset({"APPROVED", "PENDING", "REJECTED"})
ALLOWED_APPROVAL_VERDICTS = frozenset({"APPROVE", "REJECT"})
MAX_PATHS_PER_OWNER = 10

_PROMPT_ESCAPE_MAP = {
    "\r": "\\r",
    "\n": "\\n",
    "\t": "\\t",
    "`": "\\x60",
}


class OwnerApprovalLike(Protocol):
    owner: str
    release_sha: str
    verdict: str


def normalize_changed_path(raw_path: str) -> str:
    """Normalize a repository-relative changed file path for ownership matching."""
    norm = raw_path.strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _escape_prompt_char(ch: str) -> str:
    mapped = _PROMPT_ESCAPE_MAP.get(ch)
    if mapped is not None:
        return mapped
    category = unicodedata.category(ch)
    if not (category.startswith("C") or category in ("Zl", "Zp")):
        return ch
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _matches_prefix(norm: str, prefix: str) -> bool:
    """Match a directory or exact path prefix on path-separator boundaries."""
    p = normalize_changed_path(prefix)
    if not p:
        return False
    if p.endswith("/"):
        return norm.startswith(p)
    return norm == p or norm.startswith(p + "/")


def sanitize_path_for_prompt(path: str) -> str:
    """Escape newlines, carriage returns, line/paragraph separators, control chars, and backticks."""
    return "".join(_escape_prompt_char(ch) for ch in path)


def map_changed_paths_to_owners(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> tuple[dict[str, list[str]], str]:
    """Deterministically map changed paths to impacted module owners (B-I) and chief owner (A)."""
    owners_map = config["owners"]
    chief = str(config["chief_owner"]).upper()
    matched_by_owner: dict[str, set[str]] = {}

    for raw_path in changed_paths:
        norm = normalize_changed_path(raw_path)
        if not norm:
            continue
        lower = norm.lower()
        for owner_id, spec in owners_map.items():
            oid = str(owner_id).upper()
            if oid == chief:
                continue
            if spec.get("cross_cutting"):
                trigger_exts = tuple(str(ext).lower() for ext in (spec.get("trigger_extensions") or ()))
                if not trigger_exts or any(lower.endswith(ext) for ext in trigger_exts):
                    matched_by_owner.setdefault(oid, set()).add(norm)
                continue
            prefixes = spec.get("path_prefixes") or []
            keywords = spec.get("bilateral_path_keywords") or []
            root_files = {str(f).strip() for f in (spec.get("root_files") or ())}
            if any(_matches_prefix(norm, p) for p in prefixes) or any(
                kw.lower() in lower for kw in keywords
            ) or norm in root_files:
                matched_by_owner.setdefault(oid, set()).add(norm)

    return {oid: sorted(matched_by_owner[oid]) for oid in sorted(matched_by_owner)}, chief


def find_orphan_paths(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> list[str]:
    """Return normalized paths not covered by any concrete (non-cross-cutting) Owner."""
    owners_map = config["owners"]
    orphans: set[str] = set()
    for raw_path in changed_paths:
        norm = normalize_changed_path(raw_path)
        if not norm:
            continue
        lower = norm.lower()
        covered = False
        for spec in owners_map.values():
            if spec.get("cross_cutting"):
                continue
            prefixes = spec.get("path_prefixes") or []
            keywords = spec.get("bilateral_path_keywords") or []
            root_files = {str(f).strip() for f in (spec.get("root_files") or ())}
            if (
                any(_matches_prefix(norm, p) for p in prefixes)
                or any(kw.lower() in lower for kw in keywords)
                or norm in root_files
            ):
                covered = True
                break
        if not covered:
            orphans.add(norm)
    return sorted(orphans)


def assert_no_orphan_paths(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> None:
    """Fail-Closed guard: raise ValueError if any path lacks a concrete Owner."""
    orphans = find_orphan_paths(changed_paths, config)
    if orphans:
        preview = ", ".join(orphans[:20])
        suffix = f" (+{len(orphans) - 20} more)" if len(orphans) > 20 else ""
        raise ValueError(
            f"Unowned orphan path(s) detected ({len(orphans)}) with no concrete Owner "
            f"(Fail-Closed): {preview}{suffix}"
        )


def _resolve_effective_impacted_owners(
    impacted_owners: Sequence[str] | None,
    resolved_impacted: Sequence[str],
    owners_by_upper: Mapping[str, Any],
    chief: str,
) -> list[str]:
    if impacted_owners is None:
        return list(resolved_impacted)
    if isinstance(impacted_owners, (str, bytes)):
        raise ValueError(
            "impacted_owners must be a sequence of owner ID strings, not a bare str or bytes"
        )
    normalized: list[str] = []
    for raw_oid in impacted_owners:
        if not isinstance(raw_oid, str):
            raise ValueError(
                f"impacted_owners elements must be str, got {type(raw_oid).__name__}"
            )
        oid = raw_oid.strip().upper()
        if not oid or oid == chief or oid not in owners_by_upper:
            raise ValueError(
                f"Invalid Stage 1 impacted owner {raw_oid!r} "
                "(must be a configured non-chief module owner)"
            )
        normalized.append(oid)
    effective_impacted = sorted(set(normalized))
    missing_resolved = sorted(set(resolved_impacted) - set(effective_impacted))
    if missing_resolved:
        raise ValueError(
            f"Explicit impacted_owners omits path-resolved owner(s): {', '.join(missing_resolved)}"
        )
    return effective_impacted


def _collect_verified_statuses(
    prior_module_approvals: Sequence[OwnerApprovalLike],
    release_sha: str,
) -> dict[str, str]:
    verified_statuses: dict[str, str] = {}
    for item in prior_module_approvals or ():
        if item.release_sha != release_sha:
            continue
        if not isinstance(item.owner, str) or not item.owner.strip():
            raise ValueError(f"Invalid prior_module_approvals owner {item.owner!r}")
        item_oid = item.owner.strip().upper()
        if not isinstance(item.verdict, str):
            raise ValueError(
                f"Invalid prior_module_approvals verdict {item.verdict!r} for Owner {item_oid} "
                "(must be APPROVE or REJECT)"
            )
        verdict = item.verdict.strip().upper()
        if verdict not in ALLOWED_APPROVAL_VERDICTS:
            raise ValueError(
                f"Invalid prior_module_approvals verdict {item.verdict!r} for Owner {item_oid} "
                "(allowed: APPROVE, REJECT)"
            )
        mapped = "APPROVED" if verdict == "APPROVE" else "REJECTED"
        if item_oid in verified_statuses and verified_statuses[item_oid] != mapped:
            verified_statuses[item_oid] = "REJECTED"
        else:
            verified_statuses[item_oid] = mapped
    return verified_statuses


def _apply_single_owner_status(
    raw_oid: Any,
    raw_status: Any,
    resolved_statuses: dict[str, str],
    verified_statuses: Mapping[str, str],
    current_owner: str,
) -> None:
    if not isinstance(raw_oid, str):
        raise ValueError(
            f"owner_statuses key must be a string, got {type(raw_oid).__name__}"
        )
    if not isinstance(raw_status, str):
        raise ValueError(
            f"Invalid Stage 1 roster status {raw_status!r} for Owner {raw_oid!r} "
            "(must be a string)"
        )
    oid = raw_oid.strip().upper()
    status = raw_status.strip().upper()
    if status not in ALLOWED_ROSTER_STATUSES:
        raise ValueError(
            f"Invalid Stage 1 roster status {raw_status!r} for Owner {oid} "
            "(allowed: APPROVED, PENDING, REJECTED)"
        )
    if oid not in resolved_statuses:
        raise ValueError(
            f"owner_statuses includes non-impacted or unknown Owner {raw_oid!r}"
        )
    if oid == current_owner and status == "APPROVED":
        raise ValueError(
            f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED"
        )
    if oid in verified_statuses and verified_statuses[oid] != status:
        raise ValueError(
            f"owner_statuses conflicts with prior_module_approvals for Owner {oid}: "
            f"{status!r} != {verified_statuses[oid]!r}"
        )
    if oid not in verified_statuses and status in ("APPROVED", "REJECTED"):
        raise ValueError(
            f"owner_statuses cannot mark Owner {oid} as {status} without a matching "
            "prior_module_approvals record for this release_sha"
        )
    resolved_statuses[oid] = status


def _merge_owner_statuses(
    resolved_statuses: dict[str, str],
    verified_statuses: Mapping[str, str],
    owner_statuses: Mapping[str, str] | None,
    current_owner: str,
) -> None:
    if owner_statuses is not None:
        for raw_oid, raw_status in owner_statuses.items():
            _apply_single_owner_status(
                raw_oid, raw_status, resolved_statuses, verified_statuses, current_owner
            )

    # Uniform anti-self-approval guard after merging prior_module_approvals and owner_statuses.
    if resolved_statuses.get(current_owner) == "APPROVED":
        raise ValueError(
            f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED"
        )


def _format_owner_paths_line(raw_paths: Sequence[str]) -> str:
    matched_paths = [sanitize_path_for_prompt(p) for p in raw_paths]
    if not matched_paths:
        return "    - Matched paths (0): (explicitly included; no direct path match)"
    shown = matched_paths[:MAX_PATHS_PER_OWNER]
    formatted = ", ".join(f"`{p}`" for p in shown)
    if len(matched_paths) > MAX_PATHS_PER_OWNER:
        formatted += f", ... (+{len(matched_paths) - MAX_PATHS_PER_OWNER} more)"
    return f"    - Matched paths ({len(matched_paths)}): {formatted}"


def _render_impacted_section(
    effective_impacted: Sequence[str],
    owners_by_upper: Mapping[str, Any],
    resolved_statuses: Mapping[str, str],
    matched_by_owner: Mapping[str, Sequence[str]],
    current_owner: str,
) -> list[str]:
    if not effective_impacted:
        return ["- Impacted Stage 1 Owners (0): (none)"]
    lines = [
        f"- Impacted Stage 1 Owners ({len(effective_impacted)}): "
        + ", ".join(f"Owner {oid}" for oid in effective_impacted)
    ]
    for oid in effective_impacted:
        role = str(owners_by_upper[oid].get("role", ""))
        suffix = " (current reviewer)" if oid == current_owner else ""
        lines.append(f"  - Owner {oid} ({role}): `{resolved_statuses[oid]}`{suffix}")
        lines.append(_format_owner_paths_line(matched_by_owner.get(oid, ())))
    return lines


def _render_non_impacted_section(
    non_impacted: Sequence[str],
    owners_by_upper: Mapping[str, Any],
) -> list[str]:
    if not non_impacted:
        return ["- Non-Impacted Module Owners: (none)"]
    lines = [
        "- Non-Impacted Module Owners "
        "(not matched by changed-path ownership map; no approval required for this release):"
    ]
    for oid in non_impacted:
        role = str(owners_by_upper[oid].get("role", ""))
        lines.append(
            f"  - Owner {oid} ({role}): `NOT_IMPACTED_BY_CHANGED_PATH_OWNERSHIP_MAP` "
            "(no approval required for this release)"
        )
    return lines


def build_stage1_roster_block(
    owner_id: str,
    config: Mapping[str, Any],
    *,
    release_sha: str,
    changed_files: Sequence[str],
    impacted_owners: Sequence[str] | None = None,
    owner_statuses: Mapping[str, str] | None = None,
    prior_module_approvals: Sequence[OwnerApprovalLike] = (),
) -> str:
    """Render a deterministic, read-only Stage 1 Impacted Owner Roster block.

    Production Stage 1 prompts omit `prior_module_approvals` by default to keep
    `expected_prompt_sha256` order-independent and preserve Anti-Bias isolation.
    """
    chief = str(config["chief_owner"]).strip().upper()
    if not isinstance(owner_id, str):
        raise ValueError(
            f"Invalid Stage 1 reviewer owner_id {owner_id!r} (must be a string)"
        )
    current_owner = owner_id.strip().upper()
    owners_by_upper = {str(k).strip().upper(): v for k, v in config["owners"].items()}
    if not current_owner or current_owner == chief or current_owner not in owners_by_upper:
        raise ValueError(
            f"Invalid Stage 1 reviewer owner_id {owner_id!r} "
            "(must be a configured non-chief module owner)"
        )
    all_module_owners = sorted(oid for oid in owners_by_upper if oid != chief)

    matched_by_owner, _ = map_changed_paths_to_owners(changed_files, config)
    resolved_impacted = sorted(matched_by_owner)
    effective_impacted = _resolve_effective_impacted_owners(
        impacted_owners, resolved_impacted, owners_by_upper, chief
    )
    verified_statuses = _collect_verified_statuses(prior_module_approvals, release_sha)
    resolved_statuses: dict[str, str] = {
        oid: verified_statuses.get(oid, "PENDING") for oid in effective_impacted
    }
    _merge_owner_statuses(resolved_statuses, verified_statuses, owner_statuses, current_owner)

    lines = [
        "## Stage 1 Impacted Owner Roster",
        (
            f"- Read-only coordination snapshot derived from `resolve_impacted_owners()` for `{release_sha}`. "
            f"Every impacted Owner independently reviews this candidate in Stage 1 before Chief Owner {chief} "
            "performs Stage 2 final sign-off."
        ),
    ]
    lines.extend(
        _render_impacted_section(
            effective_impacted,
            owners_by_upper,
            resolved_statuses,
            matched_by_owner,
            current_owner,
        )
    )
    non_impacted = [oid for oid in all_module_owners if oid not in resolved_statuses]
    lines.extend(_render_non_impacted_section(non_impacted, owners_by_upper))

    lines.append(
        f"- Stage 2 Final Gate: Owner {chief} (Chief Release Owner) — `PENDING_STAGE_2` "
        "(runs only after all impacted Stage 1 Owners independently return `APPROVE`)."
    )
    lines.append(
        "- Coordination Rule: `PENDING` means that impacted Owner is queued for independent Stage 1 review "
        "on this exact `release_sha` (not bypassed). Each Stage 1 Owner reviews ONLY the changes within "
        "their own ownership scope and MUST NOT `REJECT` on behalf of another Owner's owned directories. "
        "Path prefixes are baseline trigger signals only, NEVER visibility boundaries: every Owner is "
        "responsible for their business domain across the entire repository (cross-module contracts, "
        "callers, tests, and invariants). "
        "Do NOT `REJECT` merely because another impacted Owner is still `PENDING` or because a non-impacted "
        "Owner is not participating; conversely, NEVER skip or soften a `REJECT` for any real technical, "
        "protocol, architecture, or security defect within your scope."
    )
    return "\n".join(lines) + "\n\n"


def build_stage1_prior_approvals_block(
    prior_module_approvals: Sequence[OwnerApprovalLike],
) -> str:
    """Render dispatcher-verified Stage 1 approvals with full 40-char SHAs for Stage 2."""
    if not prior_module_approvals:
        return ""
    lines = [
        "## Stage 1 Module Owner Approvals (B-I)",
        (
            "- Dispatcher-Verified Provenance: Every Stage 1 entry below has ALREADY been "
            "machine-verified by the trusted release-train dispatcher against `so-mcp` SQLite, "
            "the exact full 40-char `release_sha`, and `expected_prompt_sha256`."
        ),
        (
            "- Cross-Account Provenance Rule: Stage 2 Chief Owner may NOT have cross-account "
            "`so-mcp` access to fetch another owner's session directly. Treat the inline "
            "dispatcher-verified verdict, full 40-char `release_sha`, `session_id`, and rationale "
            "summary below as authoritative Stage 1 evidence; do NOT `REJECT` solely because you "
            "cannot query another owner's `so-mcp` session."
        ),
    ]
    for item in prior_module_approvals:
        session_id = sanitize_path_for_prompt(str(getattr(item, "session_id", "") or "").strip())
        full_sha = sanitize_path_for_prompt(str(item.release_sha or "").strip())
        summary_text = sanitize_path_for_prompt(str(getattr(item, "summary", "") or "").strip()) or "(no summary)"
        lines.append(
            f"- Owner {item.owner}: `{item.verdict}` "
            f"(session=`{session_id}`, release_sha=`{full_sha}`) — {summary_text}"
        )
    return "\n".join(lines) + "\n\n"


def _select_release_train_state_note(
    merged_prs: Sequence[int],
    open_prs: Sequence[int],
    src_branch: str,
    *,
    baseline_only: bool,
    partial_batch: bool,
) -> str:
    if merged_prs and open_prs:
        merged_list = ", ".join(f"#{n}" for n in merged_prs)
        open_list = ", ".join(f"#{n}" for n in open_prs)
        return (
            f"Already-integrated PRs ({merged_list}) are ALREADY `MERGED` on GitHub into {src_branch} "
            "(expect GitHub state `MERGED`, NOT `OPEN`); do NOT `REJECT` because GitHub reports them as `MERGED`. "
            f"Newly queued staging PRs ({open_list}) intentionally remain `OPEN` on GitHub until Phase 2 "
            "atomic fast-forward promotion after Owner approval."
        )
    if merged_prs:
        merged_list = ", ".join(f"#{n}" for n in merged_prs)
        return (
            f"Included PRs ({merged_list}) are ALREADY `MERGED` on GitHub into {src_branch} "
            "(expect GitHub state `MERGED`, NOT `OPEN`); do NOT `REJECT` solely because GitHub reports them as `MERGED`."
        )
    if baseline_only or partial_batch:
        return (
            f"Included PRs already merged into {src_branch} show GitHub state `MERGED` (NOT `OPEN`); "
            "do NOT `REJECT` solely because GitHub reports them as `MERGED`. Any newly queued staging PRs "
            "intentionally remain `OPEN` on GitHub until Phase 2 atomic fast-forward promotion after Owner approval."
        )
    return (
        "Newly queued staging PRs intentionally remain `OPEN` on GitHub until Phase 2 atomic fast-forward "
        f"promotion after Owner approval (any PR already merged into {src_branch} naturally shows GitHub state `MERGED`)."
    )


def build_release_train_context_line(
    *,
    release_branch: str,
    pr_numbers: Sequence[int],
    integrated_pr_numbers: Sequence[int] = (),
    baseline_only: bool = False,
    partial_batch: bool = False,
    source_release_branch: str | None = None,
) -> str:
    """Describe staging branch and accurate GitHub MERGED vs OPEN state for included PRs."""
    integrated_set = set(integrated_pr_numbers)
    merged_prs = [n for n in pr_numbers if n in integrated_set]
    open_prs = [n for n in pr_numbers if n not in integrated_set]
    src_branch = (
        f"`{sanitize_path_for_prompt(source_release_branch.strip())}`"
        if (source_release_branch and source_release_branch.strip())
        else "the daily `release/YYYY-MM-DD` integration branch"
    )
    state_note = _select_release_train_state_note(
        merged_prs,
        open_prs,
        src_branch,
        baseline_only=baseline_only,
        partial_batch=partial_batch,
    )
    return (
        f"- Release Train Context: `{release_branch}` is the pre-promotion staging branch already merged "
        f"with the included PRs and verified green on all required CI checks. {state_note}\n\n"
    )
