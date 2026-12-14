#!/usr/bin/env python3
"""Prompt fallback constants and config/path validators for release_approval.py."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Sequence

_GLOBAL_CONTRACT_V2_FALLBACK = (
    "# Global ChatGPT Session Contract v2 (Authoritative Reference)\n"
    "- Contract: `14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md` (ACTIVE; supersedes v1)\n"
    "- Local coding agents (OpenCode / Codex / Claude Code) after `claim_issue.py` and cold-start "
    "`so-mcp` release-train approval sessions are authorized channels. Do NOT report `BLOCKED` "
    "merely because a PR was authored by a local coding agent or dispatched via `so-mcp`.\n"
    "- Full approval roster is Owner A–K (module owners B–I, cross-cutting quality/architecture owners J/K, "
    "and chief release owner A under `release-owners.json` v2); verify exact `release_sha` within your Owner "
    "authority and output `AIMBA_RELEASE_APPROVAL`."
)

_RELEASE_APPROVAL_BAN_RE = re.compile(
    r"(?:"
    r"非审批型横切专家角色"
    r"|non-approving\s+cross-cutting\s+specialist\s+role"
    r"|(?:严禁自赋或输出|严禁输出|must\s+not\s+self-issue|never\s+emit)[\s\S]{0,60}?AIMBA_RELEASE_APPROVAL"
    r")",
    re.IGNORECASE,
)
_STALE_AI_APPROVAL_RE = re.compile(r"A[–-]I\s*主理人审批")
_OWNER_AI_REF_RE = re.compile(r"\bOwners?\s+(?:A|B)[–-]I\b", re.IGNORECASE)
_OWNER_AK_REF_RE = re.compile(r"\bOwners?\s+A[–-]K\b", re.IGNORECASE)


def _contains_release_approval_ban(text: str) -> bool:
    """Return True if a prompt contains legacy non-approving or AIMBA_RELEASE_APPROVAL ban clauses."""
    return bool(_RELEASE_APPROVAL_BAN_RE.search(text))


def _is_stale_ai_only_global_contract(text: str) -> bool:
    """Return True if a global contract still restricts release approval to legacy Owners A-I."""
    if _STALE_AI_APPROVAL_RE.search(text):
        return True
    if _OWNER_AI_REF_RE.search(text) and not _OWNER_AK_REF_RE.search(text):
        return True
    return False


def _validate_repo_relative_path(raw_path: str, *, repo_root: Path | None = None) -> Path:
    """Reject empty, absolute, backslash, NUL, '..'-traversal, or symlink-escaping paths."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise ValueError(f"Invalid repository-relative path: {raw_path!r}")
    rel = Path(raw_path.strip())
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ValueError(f"Path traversal or absolute path forbidden: {raw_path!r}")
    if repo_root is not None:
        root_resolved = repo_root.resolve()
        target_resolved = (root_resolved / rel).resolve()
        if not target_resolved.is_relative_to(root_resolved):
            raise ValueError(f"Path escapes repository root: {raw_path!r}")
    return rel


def _validate_owner_entry(oid: Any, spec: Any, source: str) -> None:
    if not isinstance(spec, dict):
        raise ValueError(f"Invalid owner entry {oid!r} ({source}): expected object")
    for list_key in ("path_prefixes", "root_files", "bilateral_path_keywords", "trigger_extensions"):
        if list_key not in spec:
            continue
        val = spec[list_key]
        if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
            raise ValueError(f"Invalid {list_key} for owner {oid!r} ({source})")


def _validate_release_owners_config(data: Any, source: str) -> dict[str, Any]:
    """Fail-closed schema validation for release-owners.json (v1 & v2)."""
    if not isinstance(data, dict):
        raise ValueError(f"Invalid release owners config ({source}): expected JSON object")
    owners = data.get("owners")
    chief = data.get("chief_owner")
    if not isinstance(owners, dict) or not owners or not isinstance(chief, str) or not chief.strip():
        raise ValueError(f"Invalid release owners config ({source}): missing owners or chief_owner")
    schema_version = data.get("schema_version", 1)
    if schema_version not in (1, 2) or isinstance(schema_version, bool):
        raise ValueError(f"Unsupported release owners schema_version ({source}): {schema_version!r}")
    for oid, spec in owners.items():
        _validate_owner_entry(oid, spec, source)
    if schema_version == 2:
        upper_keys = {str(k).upper(): v for k, v in owners.items()}
        if chief.strip().upper() not in upper_keys:
            raise ValueError(f"Invalid v2 release owners config ({source}): chief_owner {chief!r} not in owners")
        if "J" not in upper_keys or "K" not in upper_keys:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner J and Owner K are required")
        if upper_keys["K"].get("cross_cutting") is not True:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner K must set cross_cutting=true")
    return data


def _build_owner_prompt_stage_label(owner_id: str, *, is_chief: bool, pr_candidate_mode: bool) -> str:
    if pr_candidate_mode:
        return (
            "FINAL CHIEF RELEASE OWNER SIGN-OFF (Stage 2 — Single-PR Pre-Merge Owner Gate)"
            if is_chief
            else f"MODULE OWNER RELEASE GATE — Owner {owner_id} (Stage 1 — Single-PR Pre-Merge Owner Gate)"
        )
    return (
        "FINAL CHIEF RELEASE OWNER SIGN-OFF (Stage 2)"
        if is_chief
        else f"MODULE OWNER RELEASE GATE — Owner {owner_id} (Stage 1)"
    )


def _build_owner_prompt_mode_blocks(
    *,
    baseline_only: bool,
    partial_batch: bool,
    release_branch: str,
    release_sha: str,
    source_release_branch: str | None,
    sanitize_path_fn: Callable[[str], str],
) -> tuple[str, str]:
    baseline_only_block = ""
    if baseline_only and not partial_batch:
        baseline_only_block = (
            "## Baseline-Only Review Mode (0 New Candidate PRs)\n"
            "- All newly queued candidate PRs have been ejected; `release_sha` equals the already-integrated baseline only.\n"
            "- Apply the same Owner review standards without lowering defect or risk thresholds.\n"
            "- If the already-integrated baseline has no real defect or material unverified risk, output `verdict: APPROVE` with `rejected_prs: none`.\n"
            "- If an already-integrated baseline PR has a real defect, output `verdict: REJECT` and cite the exact offending positive PR number(s) from `Included PRs` in `rejected_prs` (which isolates only the offending PR(s) and git-conflicting dependents from this promotion replay without rewriting the integration branch, allowing unrelated passing PRs to promote cleanly).\n"
            "- NEVER output `verdict: REJECT` with `rejected_prs: none` or `[]`; that is an invalid Fail-Closed contract violation.\n\n"
        )
    partial_batch_block = ""
    if partial_batch:
        src_branch = sanitize_path_fn(str(source_release_branch).strip())
        partial_batch_block = (
            "## Prefix Small-Batch Incremental Promotion Mode\n"
            f"- This run is an authorized prefix small-batch incremental promotion (`--max-commits` / `AIMBA_MAX_COMMITS_PER_BATCH`): `{release_branch}` (`{release_sha}`) is intentionally a strict prefix slice of `{src_branch}`.\n"
            f"- Review scope is strictly `main..{release_sha}` and the `Included PRs` listed above (`release_sha` is the frozen batch HEAD; `{release_branch}` is the staging branch; `{src_branch}` is the full source integration branch).\n"
            f"- Do NOT `REJECT` solely because `{src_branch}` contains additional subsequent commits not yet included in this batch or because `{release_branch}` lags the tip of `{src_branch}`.\n"
            f"- All technical, architectural, security, CI, invariant, and evidence gates on `main..{release_sha}` remain strictly enforced without relaxation.\n"
            "- If any included PR in this batch has a real defect or material unverified risk, output `verdict: REJECT` and cite the exact offending positive PR number(s) from `Included PRs` in `rejected_prs` (which isolates only the offending PR(s) and git-conflicting dependents so unrelated passing PRs can still promote); NEVER output `verdict: REJECT` with `rejected_prs: none` or `[]`.\n\n"
        )
    return baseline_only_block, partial_batch_block


def _build_owner_prompt_header_block(
    *,
    stage_label: str,
    owner_id: str,
    role: str,
    is_chief: bool,
    norm_repo: str | None,
    release_branch: str,
    release_sha: str,
    base_sha: str | None,
    effective_scope_fp: str | None,
    pr_numbers: Sequence[int],
    pr_list: str,
    pr_candidate_mode: bool,
    total_batch_pr_count: int | None,
    release_train_context_line: str,
) -> str:
    repo_line = f"- Target Repository: `{norm_repo}`\n" if norm_repo else ""
    diff_range_line = f"- Exact Diff Range (`base..head`): `{base_sha}..{release_sha}`\n" if base_sha else ""
    scope_fp_line = (
        f"- Domain Scope Fingerprint (`base..head`): `{effective_scope_fp}`\n"
        if (not is_chief and effective_scope_fp)
        else ""
    )
    if pr_candidate_mode:
        diff_ref = f"`{base_sha}..{release_sha}`" if base_sha else f"PR HEAD `{release_sha}`"
        pr_context_line = (
            f"- Release Train Context: Single-PR Pre-Merge Owner Gate — PR {pr_list} is an unmerged `OPEN` "
            f"PR candidate targeting base branch `{release_branch}`. Inspect strictly the PR diff ({diff_ref}) "
            f"and bind `release_sha` verbatim to `{release_sha}`; do NOT expect `{release_branch}` to point to "
            f"`{release_sha}` and do NOT reject because `{release_branch}` has moved ahead.\n\n"
        )
        return (
            f"# {stage_label}\n"
            f"- Review Mode: Single-PR Pre-Merge Owner Gate (单 PR 合入前预审)\n"
            f"- Role: Owner {owner_id} — {role}\n"
            + repo_line
            + f"- Target Base Branch: `{release_branch}`\n"
            f"- PR Candidate HEAD SHA (bind `release_sha` verbatim to this PR head commit; this is the unmerged PR branch HEAD, NOT the current tip of `{release_branch}` — do NOT reject because `{release_branch}` has moved ahead): `{release_sha}`\n"
            + diff_range_line
            + scope_fp_line
            + f"- Included PRs: {pr_list}\n\n"
            + pr_context_line
        )
    pr_scope_line = (
        f"- PR Scope: Showing {len(pr_numbers)}/{total_batch_pr_count} batch PRs impacting Owner {owner_id}\n"
        if (not is_chief and total_batch_pr_count is not None and total_batch_pr_count > len(pr_numbers))
        else ""
    )
    return (
        f"# {stage_label}\n"
        f"- Role: Owner {owner_id} — {role}\n"
        + repo_line
        + f"- Candidate Branch: `{release_branch}`\n"
        f"- Candidate HEAD SHA (must match verbatim): `{release_sha}`\n"
        + diff_range_line
        + scope_fp_line
        + f"- Included PRs: {pr_list}\n"
        + pr_scope_line
        + "\n"
        + f"{release_train_context_line}"
    )
