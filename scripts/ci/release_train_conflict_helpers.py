"""Shared AI merge/revert conflict-resolution prompt and resolver helpers."""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Callable, Mapping

_MOD = sys.modules[__name__]
for _alias in ("release_train_conflict_helpers", "scripts.ci.release_train_conflict_helpers"):
    sys.modules.setdefault(_alias, _MOD)


@dataclass(frozen=True)
class ConflictContext:
    repo: str
    active_release_branch: str
    main_sha: str
    release_sha: str
    conflict_files: Mapping[str, str]
    main_hotfix_diff: str


def build_conflict_resolution_prompt(ctx: ConflictContext) -> str:
    parts = [
        "You are resolving Git merge conflicts while syncing `main` back into an active release branch.",
        f"Repository: {ctx.repo} | Release: {ctx.active_release_branch} ({ctx.release_sha[:12]}) | Main: {ctx.main_sha[:12]}",
        "MANDATORY RULES:",
        "1. PRESERVE all emergency hotfix logic from `main` — never drop or revert hotfix fixes.",
        "2. PRESERVE non-conflicting and compatible changes already on the active `release/*` branch.",
        '3. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "4. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
        "\n### Main Hotfix Diff Context (truncated)", ctx.main_hotfix_diff[:20000], "\n### Conflicted Files",
    ]
    for path, content in sorted(ctx.conflict_files.items()):
        parts.append(f"--- FILE: {path} ---\n{content}")
    return "\n".join(parts)


def build_revert_conflict_resolution_prompt(ctx: ConflictContext) -> str:
    """Prompt for `git revert target_sha`: remove A while preserving downstream work."""
    parts = [
        "You are resolving conflicts produced by `git revert --no-commit target_sha`.",
        f"Repository: {ctx.repo} | Release branch: {ctx.active_release_branch} | target_sha: {ctx.main_sha}",
        "MANDATORY REVERT SEMANTICS:",
        f"1. Revert target_sha {ctx.main_sha}: completely remove/undo every change introduced by ancestor A.",
        "2. Preserve all valid downstream PR changes and later commits that are not part of target_sha.",
        "3. Where the same lines conflict, choose content that excludes target_sha's contribution while retaining downstream intent.",
        "4. Do not restore target_sha's feature/hotfix logic merely because it appears in the conflict context.",
        '5. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "6. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
        "\n### Target commit diff (the changes to remove)", ctx.main_hotfix_diff[:20000],
        "\n### Conflicted files",
    ]
    for path, content in sorted(ctx.conflict_files.items()):
        parts.append(f"--- FILE: {path} ---\n{content}")
    return "\n".join(parts)


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    candidate = fence.group(1) if fence else text
    if not candidate.startswith("{"):
        s, e = candidate.find("{"), candidate.rfind("}")
        if s != -1 and e > s:
            candidate = candidate[s : e + 1]
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("files"), dict):
        raise ValueError("AI conflict resolver output must be JSON object with 'files' mapping")
    return parsed


def default_ai_conflict_resolver(
    ctx: ConflictContext,
    *,
    eval_cmd: str,
    timeout_seconds: int = 600,
    prompt_builder_fn: Callable[[ConflictContext], str] = build_conflict_resolution_prompt,
) -> dict[str, str]:
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for AI conflict resolution")
    proc_env = dict(os.environ)
    proc_env["AIMBA_EXPECTED_MAIN_SHA"] = ctx.main_sha.strip().lower()
    proc = subprocess.run(
        shlex.split(eval_cmd), input=prompt_builder_fn(ctx),
        capture_output=True, text=True, timeout=timeout_seconds, check=False, env=proc_env,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"AI conflict resolver exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    try:
        parsed = _extract_json_object(proc.stdout)
    except ValueError as exc:
        stdout_prefix = (proc.stdout or "").strip()[:200]
        stderr_prefix = (proc.stderr or "").strip()[:200]
        raise ValueError(
            f"AI conflict resolver output rejected: {exc}; "
            f"stdout_prefix={stdout_prefix!r}; stderr_prefix={stderr_prefix!r}"
        ) from exc
    return {str(k): str(v) for k, v in parsed["files"].items()}
