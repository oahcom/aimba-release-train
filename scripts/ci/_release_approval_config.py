#!/usr/bin/env python3
"""Prompt fallback constants and config/path validators for release_approval.py."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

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
        if not isinstance(spec, dict):
            raise ValueError(f"Invalid owner entry {oid!r} ({source}): expected object")
        for list_key in ("path_prefixes", "root_files", "bilateral_path_keywords", "trigger_extensions"):
            if list_key in spec:
                val = spec[list_key]
                if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                    raise ValueError(f"Invalid {list_key} for owner {oid!r} ({source})")
    if schema_version == 2:
        upper_keys = {str(k).upper(): v for k, v in owners.items()}
        if chief.strip().upper() not in upper_keys:
            raise ValueError(f"Invalid v2 release owners config ({source}): chief_owner {chief!r} not in owners")
        if "J" not in upper_keys or "K" not in upper_keys:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner J and Owner K are required")
        if upper_keys["K"].get("cross_cutting") is not True:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner K must set cross_cutting=true")
    return data
