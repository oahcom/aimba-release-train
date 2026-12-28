"""Shared AI merge/revert conflict-resolution prompt and resolver helpers."""
from __future__ import annotations

import inspect
import json
import os
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping

try:
    from scripts.ci.release_train_prompt_budget import (
        MAX_PROMPT_UTF8_BYTES,
        _shrink_text_with_marker,
        utf8_byte_len,
    )
except ImportError:  # pragma: no cover
    from release_train_prompt_budget import (  # type: ignore[no-redef]
        MAX_PROMPT_UTF8_BYTES,
        _shrink_text_with_marker,
        utf8_byte_len,
    )

_MOD = sys.modules[__name__]
for _alias in ("release_train_conflict_helpers", "scripts.ci.release_train_conflict_helpers"):
    sys.modules.setdefault(_alias, _MOD)

CONFLICT_PROMPT_MAX_BYTES_ENV = "AIMBA_CONFLICT_PROMPT_MAX_BYTES"
_MIN_CONFLICT_PROMPT_BYTES = 1024
_DEFAULT_DIFF_CHAR_CAP = 20_000


@dataclass(frozen=True)
class ConflictContext:
    repo: str
    active_release_branch: str
    main_sha: str
    release_sha: str
    conflict_files: Mapping[str, str]
    main_hotfix_diff: str


def resolve_conflict_prompt_max_bytes(env: Mapping[str, str] | None = None) -> int:
    """Resolve conflict prompt UTF-8 byte ceiling strictly in [1024, MAX_PROMPT_UTF8_BYTES]."""
    raw = (os.environ if env is None else env).get(CONFLICT_PROMPT_MAX_BYTES_ENV, "").strip()
    if not raw:
        return MAX_PROMPT_UTF8_BYTES
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValueError(f"invalid {CONFLICT_PROMPT_MAX_BYTES_ENV}={raw!r}: must be an integer") from exc
    if val < _MIN_CONFLICT_PROMPT_BYTES or val > MAX_PROMPT_UTF8_BYTES:
        raise ValueError(
            f"invalid {CONFLICT_PROMPT_MAX_BYTES_ENV}={val}: must be in "
            f"[{_MIN_CONFLICT_PROMPT_BYTES}, {MAX_PROMPT_UTF8_BYTES}]"
        )
    return val


def _validate_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0 or max_bytes > MAX_PROMPT_UTF8_BYTES:
        raise ValueError(f"invalid max_bytes={max_bytes!r}: must be an int in [1, {MAX_PROMPT_UTF8_BYTES}]")
    return max_bytes


def _format_conflict_files(conflict_files: Mapping[str, str]) -> str:
    return "\n".join(f"--- FILE: {path} ---\n{content}" for path, content in sorted(conflict_files.items()))


def _assemble_conflict_prompt(
    header_lines: list[str],
    diff_header: str,
    files_header: str,
    ctx: ConflictContext,
    *,
    max_bytes: int,
) -> str:
    limit = _validate_max_bytes(max_bytes)
    files_body = _format_conflict_files(ctx.conflict_files)
    fixed_parts = [*header_lines, diff_header, files_header]
    if files_body:
        fixed_parts.append(files_body)
    overhead = utf8_byte_len("\n".join(fixed_parts)) + 1  # +1 for newline after diff body
    capped_diff = ctx.main_hotfix_diff[:_DEFAULT_DIFF_CHAR_CAP]
    if overhead + utf8_byte_len(capped_diff) > limit:
        diff_budget = max(0, limit - overhead)
        capped_diff = _shrink_text_with_marker(capped_diff, diff_budget, section_name="conflict_diff")
    parts = [*header_lines, diff_header, capped_diff, files_header]
    if files_body:
        parts.append(files_body)
    return "\n".join(parts)


def build_conflict_resolution_prompt(
    ctx: ConflictContext,
    *,
    max_bytes: int = MAX_PROMPT_UTF8_BYTES,
) -> str:
    header = [
        "You are resolving Git merge conflicts while syncing `main` back into an active release branch.",
        f"Repository: {ctx.repo} | Release: {ctx.active_release_branch} ({ctx.release_sha[:12]}) | Main: {ctx.main_sha[:12]}",
        "MANDATORY RULES:",
        "1. PRESERVE all emergency hotfix logic from `main` — never drop or revert hotfix fixes.",
        "2. PRESERVE non-conflicting and compatible changes already on the active `release/*` branch.",
        '3. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "4. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
    ]
    return _assemble_conflict_prompt(
        header, "\n### Main Hotfix Diff Context (truncated)", "\n### Conflicted Files", ctx, max_bytes=max_bytes,
    )


def build_revert_conflict_resolution_prompt(
    ctx: ConflictContext,
    *,
    max_bytes: int = MAX_PROMPT_UTF8_BYTES,
) -> str:
    """Prompt for `git revert target_sha`: remove A while preserving downstream work."""
    header = [
        "You are resolving conflicts produced by `git revert --no-commit target_sha`.",
        f"Repository: {ctx.repo} | Release branch: {ctx.active_release_branch} | target_sha: {ctx.main_sha}",
        "MANDATORY REVERT SEMANTICS:",
        f"1. Revert target_sha {ctx.main_sha}: completely remove/undo every change introduced by ancestor A.",
        "2. Preserve all valid downstream PR changes and later commits that are not part of target_sha.",
        "3. Where the same lines conflict, choose content that excludes target_sha's contribution while retaining downstream intent.",
        "4. Do not restore target_sha's feature/hotfix logic merely because it appears in the conflict context.",
        '5. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "6. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
    ]
    return _assemble_conflict_prompt(
        header, "\n### Target commit diff (the changes to remove)", "\n### Conflicted files", ctx, max_bytes=max_bytes,
    )


def _call_prompt_builder(
    prompt_builder_fn: Callable[..., str], ctx: ConflictContext, max_bytes: int,
) -> str:
    try:
        params = inspect.signature(prompt_builder_fn).parameters
        max_param = params.get("max_bytes")
        accepts_max = (
            (max_param is not None and max_param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY))
            or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        )
    except (TypeError, ValueError):
        accepts_max = False
    if accepts_max:
        return prompt_builder_fn(ctx, max_bytes=max_bytes)
    return prompt_builder_fn(ctx)


def _sub_context(ctx: ConflictContext, files: Mapping[str, str]) -> ConflictContext:
    return ConflictContext(
        repo=ctx.repo, active_release_branch=ctx.active_release_branch,
        main_sha=ctx.main_sha, release_sha=ctx.release_sha,
        conflict_files=files, main_hotfix_diff=ctx.main_hotfix_diff,
    )


def plan_conflict_prompt_batches(
    ctx: ConflictContext,
    *,
    prompt_builder_fn: Callable[..., str] = build_conflict_resolution_prompt,
    max_bytes: int = MAX_PROMPT_UTF8_BYTES,
) -> list[tuple[dict[str, str], str]]:
    """Split conflicted files into prompt batches each strictly <= max_bytes (Fail-Closed)."""
    limit = _validate_max_bytes(max_bytes)
    if not ctx.conflict_files:
        prompt = _call_prompt_builder(prompt_builder_fn, ctx, limit)
        if utf8_byte_len(prompt) > limit:
            raise ValueError(f"Fail-Closed: conflict prompt ({utf8_byte_len(prompt)}B) exceeds {limit}B UTF-8 limit")
        return [({}, prompt)]

    full_prompt = _call_prompt_builder(prompt_builder_fn, ctx, limit)
    if utf8_byte_len(full_prompt) <= limit:
        return [(dict(sorted(ctx.conflict_files.items())), full_prompt)]

    batches: list[tuple[dict[str, str], str]] = []
    cur_files: dict[str, str] = {}
    cur_prompt = ""
    for path, content in sorted(ctx.conflict_files.items()):
        single_prompt = _call_prompt_builder(prompt_builder_fn, _sub_context(ctx, {path: content}), limit)
        single_bytes = utf8_byte_len(single_prompt)
        if single_bytes > limit:
            raise ValueError(
                f"Fail-Closed: single conflicted file {path!r} prompt ({single_bytes}B) exceeds "
                f"{limit}B UTF-8 hard limit"
            )
        if not cur_files:
            cur_files, cur_prompt = {path: content}, single_prompt
            continue
        trial = {**cur_files, path: content}
        trial_prompt = _call_prompt_builder(prompt_builder_fn, _sub_context(ctx, trial), limit)
        if utf8_byte_len(trial_prompt) <= limit:
            cur_files, cur_prompt = trial, trial_prompt
        else:
            batches.append((cur_files, cur_prompt))
            cur_files, cur_prompt = {path: content}, single_prompt
    if cur_files:
        batches.append((cur_files, cur_prompt))
    return batches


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
    prompt_builder_fn: Callable[..., str] = build_conflict_resolution_prompt,
    max_bytes: int | None = None,
) -> dict[str, str]:
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for AI conflict resolution")
    limit = resolve_conflict_prompt_max_bytes() if max_bytes is None else _validate_max_bytes(max_bytes)
    batches = plan_conflict_prompt_batches(ctx, prompt_builder_fn=prompt_builder_fn, max_bytes=limit)
    cmd_argv = shlex.split(eval_cmd)
    proc_env = dict(os.environ)
    proc_env["AIMBA_EXPECTED_MAIN_SHA"] = ctx.main_sha.strip().lower()
    merged: dict[str, str] = {}
    multi_batch = len(batches) > 1
    deadline = (time.monotonic() + timeout_seconds) if multi_batch else None
    for batch_files, prompt in batches:
        prompt_bytes = utf8_byte_len(prompt)
        if prompt_bytes > limit:
            raise ValueError(f"Fail-Closed: conflict prompt ({prompt_bytes}B) exceeds {limit}B UTF-8 limit")
        batch_timeout: float = timeout_seconds
        if deadline is not None:
            batch_timeout = deadline - time.monotonic()
            if batch_timeout <= 0:
                raise subprocess.TimeoutExpired(cmd_argv, timeout_seconds)
        proc = subprocess.run(
            cmd_argv, input=prompt, capture_output=True, text=True,
            encoding="utf-8", timeout=batch_timeout, check=False, env=proc_env,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"AI conflict resolver exited {proc.returncode}: {proc.stderr.strip()[:300]}")
        parsed = {str(k): str(v) for k, v in _extract_json_object(proc.stdout)["files"].items()}
        if multi_batch:
            expected_keys = set(batch_files.keys())
            if set(parsed.keys()) != expected_keys:
                raise ValueError(
                    f"Fail-Closed: conflict batch returned keys {sorted(parsed.keys())} != expected {sorted(expected_keys)}"
                )
        merged.update(parsed)
    return merged
