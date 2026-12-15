#!/usr/bin/env python3
"""Deterministic Stage 1 Impacted Owner Roster rendering and Fail-Closed guards.

Extracted from `scripts/ci/release_approval.py` to keep both modules concise and
well below the 1,000-line maintainability cap.

Production Stage 1 invocations omit `prior_module_approvals` (and `owner_statuses`)
by default so that `expected_prompt_sha256` remains order-independent across
Stage 1 owners and Anti-Bias independent review isolation is preserved.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Mapping, Protocol, Sequence

ALLOWED_ROSTER_STATUSES = frozenset({"APPROVED", "PENDING", "REJECTED"})
ALLOWED_APPROVAL_VERDICTS = frozenset({"APPROVE", "REJECT"})
MAX_PATHS_PER_OWNER = 10
_REUSED_PROVENANCE_PREFIX_RE = re.compile(
    r"^(\[(?:reused domain_scope_fingerprint=[0-9a-f]{12} from [0-9a-f]{12}"
    r"|reused per_pr_owner_scope_fingerprint:#\d+@[0-9a-f]{12}\([A-Za-z0-9._:-]+\)(?:,#\d+@[0-9a-f]{12}\([A-Za-z0-9._:-]+\))*)\])"
)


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
    out: list[str] = []
    for ch in path:
        if ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "`":
            out.append("\\x60")
        else:
            category = unicodedata.category(ch)
            if category.startswith("C") or category in ("Zl", "Zp"):
                code = ord(ch)
                if code < 0x100:
                    out.append(f"\\x{code:02x}")
                elif code < 0x10000:
                    out.append(f"\\u{code:04x}")
                else:
                    out.append(f"\\U{code:08x}")
            else:
                out.append(ch)
    return "".join(out)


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
    owners_map = config.get("owners")
    if not isinstance(owners_map, Mapping):
        return []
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
    *,
    strict: bool = True,
) -> list[str]:
    """Assert all changed paths are owned by a concrete Owner (raises ValueError when strict=True).

    Pass ``strict=False`` to return unowned orphan paths without raising (for Chief Owner A fallback).
    """
    orphans = find_orphan_paths(changed_paths, config)
    if strict and orphans:
        raise ValueError(
            f"Unowned orphan path(s) not mapped to any concrete Owner: {', '.join(orphans)}"
        )
    return orphans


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


def _merge_owner_statuses(
    resolved_statuses: dict[str, str],
    verified_statuses: Mapping[str, str],
    owner_statuses: Mapping[str, str] | None,
    current_owner: str,
) -> None:
    if owner_statuses is not None:
        for raw_oid, raw_status in owner_statuses.items():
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
            if oid in verified_statuses:
                if verified_statuses[oid] != status:
                    raise ValueError(
                        f"owner_statuses conflicts with prior_module_approvals for Owner {oid}: "
                        f"{status!r} != {verified_statuses[oid]!r}"
                    )
            elif status in ("APPROVED", "REJECTED"):
                raise ValueError(
                    f"owner_statuses cannot mark Owner {oid} as {status} without a matching "
                    "prior_module_approvals record for this release_sha"
                )
            resolved_statuses[oid] = status

    # Uniform anti-self-approval guard after merging prior_module_approvals and owner_statuses.
    if resolved_statuses.get(current_owner) == "APPROVED":
        raise ValueError(
            f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED"
        )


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
    if effective_impacted:
        lines.append(
            f"- Impacted Stage 1 Owners ({len(effective_impacted)}): "
            + ", ".join(f"Owner {oid}" for oid in effective_impacted)
        )
        for oid in effective_impacted:
            role = str(owners_by_upper[oid].get("role", ""))
            suffix = " (current reviewer)" if oid == current_owner else ""
            lines.append(f"  - Owner {oid} ({role}): `{resolved_statuses[oid]}`{suffix}")
            matched_paths = [
                sanitize_path_for_prompt(p) for p in matched_by_owner.get(oid, ())
            ]
            if matched_paths:
                shown = matched_paths[:MAX_PATHS_PER_OWNER]
                formatted = ", ".join(f"`{p}`" for p in shown)
                if len(matched_paths) > MAX_PATHS_PER_OWNER:
                    formatted += f", ... (+{len(matched_paths) - MAX_PATHS_PER_OWNER} more)"
                lines.append(f"    - Matched paths ({len(matched_paths)}): {formatted}")
            else:
                lines.append("    - Matched paths (0): (explicitly included; no direct path match)")
    else:
        lines.append("- Impacted Stage 1 Owners (0): (none)")

    non_impacted = [oid for oid in all_module_owners if oid not in resolved_statuses]
    if non_impacted:
        lines.append(
            "- Non-Impacted Module Owners "
            "(not matched by changed-path ownership map; no approval required for this release):"
        )
        for oid in non_impacted:
            role = str(owners_by_upper[oid].get("role", ""))
            lines.append(
                f"  - Owner {oid} ({role}): `NOT_IMPACTED_BY_CHANGED_PATH_OWNERSHIP_MAP` "
                "(no approval required for this release)"
            )
    else:
        lines.append("- Non-Impacted Module Owners: (none)")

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
    """Render dispatcher-verified Stage 1 provenance for Stage 2 with rationales physically stripped (blind review)."""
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
            "- Physical Blind-Review Isolation: Stage 1 owners' approval rationales and `summary` "
            "texts are physically stripped before Stage 2 prompt assembly to prevent anchoring "
            "and rubber-stamping; only neutral dispatcher-verified provenance facts are shown."
        ),
        (
            "- Cross-Account Provenance Rule: Stage 2 Chief Owner may NOT have cross-account "
            "`so-mcp` access to fetch another owner's session directly. Treat the inline "
            "dispatcher-verified status, full 40-char `release_sha`, and `session_id` below as "
            "authoritative Stage 1 provenance; do NOT `REJECT` solely because you cannot query "
            "another owner's `so-mcp` session."
        ),
    ]
    for item in prior_module_approvals:
        owner_clean = sanitize_path_for_prompt(str(getattr(item, "owner", "") or "").strip().upper())
        session_id = sanitize_path_for_prompt(str(getattr(item, "session_id", "") or "").strip())
        full_sha = sanitize_path_for_prompt(str(item.release_sha or "").strip())
        raw_summary = str(getattr(item, "summary", "") or "")
        reuse_match = _REUSED_PROVENANCE_PREFIX_RE.match(raw_summary)
        reuse_suffix = (
            f" {sanitize_path_for_prompt(reuse_match.group(1))}"
            if reuse_match is not None
            else ""
        )
        lines.append(
            f"- Owner {owner_clean}: `VERIFIED` "
            f"(session=`{session_id}`, release_sha=`{full_sha}`){reuse_suffix}"
        )
    return "\n".join(lines) + "\n\n"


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
    if merged_prs and open_prs:
        merged_list = ", ".join(f"#{n}" for n in merged_prs)
        open_list = ", ".join(f"#{n}" for n in open_prs)
        state_note = (
            f"Already-integrated PRs ({merged_list}) are ALREADY `MERGED` on GitHub into {src_branch} "
            "(expect GitHub state `MERGED`, NOT `OPEN`); do NOT `REJECT` because GitHub reports them as `MERGED`. "
            f"Newly queued staging PRs ({open_list}) intentionally remain `OPEN` on GitHub until Phase 2 "
            "atomic fast-forward promotion after Owner approval."
        )
    elif merged_prs:
        merged_list = ", ".join(f"#{n}" for n in merged_prs)
        state_note = (
            f"Included PRs ({merged_list}) are ALREADY `MERGED` on GitHub into {src_branch} "
            "(expect GitHub state `MERGED`, NOT `OPEN`); do NOT `REJECT` solely because GitHub reports them as `MERGED`."
        )
    elif baseline_only or partial_batch:
        state_note = (
            f"Included PRs already merged into {src_branch} show GitHub state `MERGED` (NOT `OPEN`); "
            "do NOT `REJECT` solely because GitHub reports them as `MERGED`. Any newly queued staging PRs "
            "intentionally remain `OPEN` on GitHub until Phase 2 atomic fast-forward promotion after Owner approval."
        )
    else:
        state_note = (
            "Newly queued staging PRs intentionally remain `OPEN` on GitHub until Phase 2 atomic fast-forward "
            f"promotion after Owner approval (any PR already merged into {src_branch} naturally shows GitHub state `MERGED`)."
        )
    return (
        f"- Release Train Context: `{release_branch}` is the pre-promotion staging branch already merged "
        f"with the included PRs and verified green on all required CI checks. {state_note}\n\n"
    )
