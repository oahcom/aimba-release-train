#!/usr/bin/env python3
"""Canonical A-I Module Owner & Chief Owner (Owner A) Release Approval Gate.

Maps changed paths in `main..release/YYYY-MM-DD` to the repository's canonical
Owners B-I (plus bilateral Security/Governance Owner I co-triggers) and Chief
Release Owner A using `scripts/ci/config/release-owners.json` and the existing
`14-ai-development/prompts/owners/{A..I}/owner-session-v*.md` prompts.

Enforces Fail-Closed release promotion:
  1. Every impacted Module Owner (B-I) must return `APPROVE` bound to the exact
     `release_sha` from a distinct cold-start session.
  2. Chief Owner A must then return `APPROVE` bound to the exact `release_sha`
     from a distinct cold-start session after reviewing B-I approvals.
  3. Any `REJECT`, SHA mismatch, duplicate/self-review session, or missing
     approval rejects promotion and surfaces any cited offending PR numbers.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

try:
    from scripts.ci.release_approval_roster import (
        ALLOWED_ROSTER_STATUSES as _ALLOWED_ROSTER_STATUSES, assert_no_orphan_paths,
        build_release_train_context_line as _build_release_train_context_line,
        build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
        build_stage1_roster_block as _build_stage1_roster_block, find_orphan_paths,
        map_changed_paths_to_owners, sanitize_path_for_prompt,
    )
    from scripts.ci.release_train_drift_gate import (
        compute_owner_domain_scope_fingerprint, log_domain_prompt_scope,
        normalize_repo_id, scope_owner_review_context,
    )
    from scripts.ci.release_train_prompt_budget import enforce_owner_prompt_byte_budget
    from scripts.ci.release_train_eleven_questions import (
        _FENCE_LINE_RE, _strip_non_authoritative_text, extract_zh_owner_prompt, mask_inline_backticks_preserving_offsets, strip_code_for_conflict_scan,
        strip_leading_yaml_frontmatter, strip_non_authoritative_block_markdown,
        strip_non_authoritative_both, strip_non_authoritative_both_with_meta,
        validate_eleven_questions_reply,
    )
    from scripts.ci.release_train_owner_rejection import parse_rejection_scope
except ImportError:
    from release_approval_roster import (  # type: ignore[no-redef]
        ALLOWED_ROSTER_STATUSES as _ALLOWED_ROSTER_STATUSES, assert_no_orphan_paths,
        build_release_train_context_line as _build_release_train_context_line,
        build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
        build_stage1_roster_block as _build_stage1_roster_block, find_orphan_paths,
        map_changed_paths_to_owners, sanitize_path_for_prompt,
    )
    from release_train_drift_gate import (  # type: ignore[no-redef]
        compute_owner_domain_scope_fingerprint, log_domain_prompt_scope,
        normalize_repo_id, scope_owner_review_context,
    )
    from release_train_prompt_budget import enforce_owner_prompt_byte_budget  # type: ignore[no-redef]
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _FENCE_LINE_RE, _strip_non_authoritative_text, extract_zh_owner_prompt, mask_inline_backticks_preserving_offsets, strip_code_for_conflict_scan,
        strip_leading_yaml_frontmatter, strip_non_authoritative_block_markdown,
        strip_non_authoritative_both, strip_non_authoritative_both_with_meta,
        validate_eleven_questions_reply,
    )
    from release_train_owner_rejection import parse_rejection_scope  # type: ignore[no-redef]
try:
    from scripts.ci.release_approval_dispatch import (
        DEFAULT_OWNER_RETRY_ATTEMPTS, _DISPATCH_SESSION_RE, _EXPLICIT_NON_RETRYABLE_RE,
        _EXPLICIT_RETRYABLE_TRUE_RE, _OWNER_NON_TRANSIENT_ERROR_RE, _OWNER_TRANSIENT_ERROR_RE,
        _STRUCTURED_SO_MCP_CODE_RE, _call_owner_eval_single_attempt, _is_retryable_owner_eval_error,
        _is_transient_outcome_unknown, _resolve_outcome_unknown_retries, _resolve_owner_eval_timeout,
        dispatch_chatgpt_owner_eval, dispatch_chatgpt_owner_eval_with_session, dispatch_owner_eval_with_retry,
    )
    from scripts.ci._release_approval_fence import scan_authoritative_fenced_approvals, strip_approval_wrapper_tags
    from scripts.ci._release_approval_verdict import (
        APPROVAL_BLOCK_RE, ApprovalGateDecision, BUG_CODE_BINDING_PROTOCOL_ERROR, BUG_CODE_CONFLICTING_VERDICT,
        BUG_CODE_DISPATCH_PROTOCOL, BUG_CODE_ELEVEN_QUESTIONS, BUG_CODE_EXPLICIT_UNKNOWN_VERDICT, BUG_CODE_INVALID_VERDICT_TOKEN,
        BUG_CODE_MALFORMED_APPROVAL_BLOCK, BUG_CODE_MISSING_APPROVAL_BLOCK, BUG_CODE_UNKNOWN, KV_RE,
        KNOWN_UNKNOWN_BUG_CODES, OwnerApproval, VALID_TRI_STATE_VERDICTS, _ALLOWED_APPROVAL_KEYS,
        _OWNER_BODY_CONFLICT_RE, _TRAILING_FENCED_APPROVAL_RE, _has_owner_body_conflict, _summary_has_body_conflict,
        VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, VERDICT_CLASSIFICATION_BUG,
        VERDICT_CLASSIFICATION_BUSINESS_REJECT, VERDICT_REJECT, VERDICT_UNKNOWN,
        _approval_match_kv_end, _extract_eleven_questions_prefix, _has_outside_backtick_verdict_line_conflict,
        approval_decision_result_fields, block_targets_owner_sha, build_unknown_bug_diagnostic,
        classify_unknown_bug_code, classify_verdict, filter_target_approval_matches,
        format_approval_blocking_reason, has_outside_body_rejection_conflict, verify_all_owner_approvals,
    )
    from scripts.ci._release_approval_config import (
        _GLOBAL_CONTRACT_V2_FALLBACK, _OWNER_AI_REF_RE, _OWNER_AK_REF_RE, _RELEASE_APPROVAL_BAN_RE,
        _STALE_AI_APPROVAL_RE, _contains_release_approval_ban, _is_stale_ai_only_global_contract,
        _validate_release_owners_config, _validate_repo_relative_path, build_v4_mission_block,
        build_v4_review_protocol_block,
    )
except ImportError:
    from release_approval_dispatch import (  # type: ignore[no-redef]
        DEFAULT_OWNER_RETRY_ATTEMPTS, _DISPATCH_SESSION_RE, _EXPLICIT_NON_RETRYABLE_RE,
        _EXPLICIT_RETRYABLE_TRUE_RE, _OWNER_NON_TRANSIENT_ERROR_RE, _OWNER_TRANSIENT_ERROR_RE,
        _STRUCTURED_SO_MCP_CODE_RE, _call_owner_eval_single_attempt, _is_retryable_owner_eval_error,
        _is_transient_outcome_unknown, _resolve_outcome_unknown_retries, _resolve_owner_eval_timeout,
        dispatch_chatgpt_owner_eval, dispatch_chatgpt_owner_eval_with_session, dispatch_owner_eval_with_retry,
    )
    from _release_approval_fence import scan_authoritative_fenced_approvals, strip_approval_wrapper_tags  # type: ignore[no-redef]
    from _release_approval_verdict import (  # type: ignore[no-redef]
        APPROVAL_BLOCK_RE, ApprovalGateDecision, BUG_CODE_BINDING_PROTOCOL_ERROR, BUG_CODE_CONFLICTING_VERDICT,
        BUG_CODE_DISPATCH_PROTOCOL, BUG_CODE_ELEVEN_QUESTIONS, BUG_CODE_EXPLICIT_UNKNOWN_VERDICT, BUG_CODE_INVALID_VERDICT_TOKEN,
        BUG_CODE_MALFORMED_APPROVAL_BLOCK, BUG_CODE_MISSING_APPROVAL_BLOCK, BUG_CODE_UNKNOWN, KV_RE,
        KNOWN_UNKNOWN_BUG_CODES, OwnerApproval, VALID_TRI_STATE_VERDICTS, _ALLOWED_APPROVAL_KEYS,
        _OWNER_BODY_CONFLICT_RE, _TRAILING_FENCED_APPROVAL_RE, _has_owner_body_conflict, _summary_has_body_conflict,
        VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, VERDICT_CLASSIFICATION_BUG,
        VERDICT_CLASSIFICATION_BUSINESS_REJECT, VERDICT_REJECT, VERDICT_UNKNOWN,
        _approval_match_kv_end, _extract_eleven_questions_prefix, _has_outside_backtick_verdict_line_conflict,
        approval_decision_result_fields, block_targets_owner_sha, build_unknown_bug_diagnostic,
        classify_unknown_bug_code, classify_verdict, filter_target_approval_matches,
        format_approval_blocking_reason, has_outside_body_rejection_conflict, verify_all_owner_approvals,
    )
    from _release_approval_config import (  # type: ignore[no-redef]
        _GLOBAL_CONTRACT_V2_FALLBACK, _OWNER_AI_REF_RE, _OWNER_AK_REF_RE, _RELEASE_APPROVAL_BAN_RE,
        _STALE_AI_APPROVAL_RE, _contains_release_approval_ban, _is_stale_ai_only_global_contract,
        _validate_release_owners_config, _validate_repo_relative_path, build_v4_mission_block,
        build_v4_review_protocol_block,
    )

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "release-owners.json"
_CONTROL_PLANE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md"

PR_NUM_RE = re.compile(r"#?(\d+)")
def strip_non_authoritative_markdown(text: str) -> str:
    """Strip non-authoritative Markdown/HTML constructs so quoted/example text can never forge verdicts."""
    return _strip_non_authoritative_text(text)


def _read_repo_file(
    repo_root: Path, rel_path: str, *, trusted_ref: str | None = None,
    timeout: float | None = None, deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> str:
    """Read a repository file from a trusted Git ref (preferred) or confined working tree."""
    if trusted_ref is not None:
        ref = trusted_ref.strip()
        if not ref or ref.startswith("-"):
            raise ValueError(f"Invalid trusted Git ref: {trusted_ref!r}")
        clean_rel = _validate_repo_relative_path(rel_path)
        effective_timeout: float | None = timeout
        if deadline_monotonic is not None:
            remaining = deadline_monotonic - clock_fn()
            if remaining <= 0.0:
                raise TimeoutError(f"deadline reached before git show {clean_rel.as_posix()}")
            effective_timeout = remaining if effective_timeout is None else min(float(effective_timeout), remaining)
        run_kw: dict[str, Any] = {"cwd": str(repo_root), "capture_output": True, "text": True, "check": True}
        if effective_timeout is not None:
            run_kw["timeout"] = effective_timeout
        try:
            proc = subprocess.run(["git", "show", f"{ref}:{clean_rel.as_posix()}"], **run_kw)
        except subprocess.TimeoutExpired as exc:
            if deadline_monotonic is not None:
                raise TimeoutError(f"deadline reached during git show {clean_rel.as_posix()}") from exc
            raise
        return proc.stdout
    clean_rel = _validate_repo_relative_path(rel_path, repo_root=repo_root)
    target = repo_root / clean_rel
    if not target.is_file():
        raise FileNotFoundError(f"Missing baseline owner prompt: {target}")
    return target.read_text(encoding="utf-8")


def load_release_owners(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    return _validate_release_owners_config(data, str(config_path))


def load_release_owners_from_git(
    repo_root: Path, ref: str, rel_path: str = "scripts/ci/config/release-owners.json",
    *, deadline_monotonic: float | None = None, clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Load release-owners.json strictly from a trusted Git ref (e.g. main_sha)."""
    raw = _read_repo_file(repo_root, rel_path, trusted_ref=ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    data = json.loads(raw)
    return _validate_release_owners_config(data, f"{ref}:{rel_path}")


def resolve_impacted_owners(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> tuple[list[str], str]:
    """Deterministically resolve impacted module owners (B-I) and chief owner (A)."""
    matched_by_owner, chief = map_changed_paths_to_owners(changed_paths, config)
    return sorted(matched_by_owner), chief


def build_owner_review_prompt(
    repo_root: Path,
    owner_id: str,
    config: Mapping[str, Any],
    *,
    release_branch: str,
    release_sha: str,
    pr_numbers: Sequence[int],
    changed_files: Sequence[str],
    diff_summary: str,
    prior_module_approvals: Sequence[OwnerApproval] = (),
    trusted_ref: str | None = None,
    impacted_owners: Sequence[str] | None = None,
    owner_statuses: Mapping[str, str] | None = None,
    baseline_only: bool = False,
    partial_batch: bool = False,
    source_release_branch: str | None = None,
    integrated_pr_numbers: Sequence[int] = (),
    domain_scoped: bool = False,
    base_sha: str | None = None,
    slim_prompt: bool = False,
    domain_scope_fingerprint: str | None = None,
    repo: str | None = None,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    pr_candidate_mode: bool = False,
) -> str:
    """Build a self-contained cold-start ChatGPT prompt prepending Global Contract v2 and the owner baseline prompt.

    Note: Production Stage 1 invocations omit `prior_module_approvals` by default so that
    `expected_prompt_sha256` remains order-independent across Stage 1 owners and Anti-Bias
    independent review isolation is preserved.
    """
    if partial_batch and not (source_release_branch and source_release_branch.strip()):
        raise ValueError("source_release_branch is required when partial_batch=True")
    norm_repo: str | None = None
    if repo is not None:
        norm_repo = normalize_repo_id(repo)
        if norm_repo is None:
            raise ValueError(f"Invalid repository identifier: {repo!r}")
    spec = config["owners"][owner_id]
    explicit_global_path = config.get("global_contract_path")
    effective_global_path = str(explicit_global_path) if explicit_global_path is not None else DEFAULT_GLOBAL_CONTRACT_PATH
    if explicit_global_path is not None:
        global_contract = _read_repo_file(
            repo_root, effective_global_path, trusted_ref=trusted_ref,
            deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
        ).strip()
    else:
        try:
            global_contract = _read_repo_file(repo_root, DEFAULT_GLOBAL_CONTRACT_PATH, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn).strip()
        except (FileNotFoundError, subprocess.CalledProcessError):
            global_contract = _GLOBAL_CONTRACT_V2_FALLBACK
    global_contract = strip_leading_yaml_frontmatter(global_contract).strip()
    if config.get("schema_version", 1) >= 2 and _is_stale_ai_only_global_contract(global_contract):
        try:
            fallback_global = strip_leading_yaml_frontmatter(
                _read_repo_file(_CONTROL_PLANE_ROOT, effective_global_path)
            ).strip()
        except (FileNotFoundError, OSError, ValueError):
            fallback_global = _GLOBAL_CONTRACT_V2_FALLBACK
        global_contract = (
            _GLOBAL_CONTRACT_V2_FALLBACK
            if _is_stale_ai_only_global_contract(fallback_global)
            else fallback_global
        )
    prompt_path = spec["prompt_path"]
    raw_owner_prompt = _read_repo_file(
        repo_root, prompt_path, trusted_ref=trusted_ref,
        deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
    ).strip()
    if _contains_release_approval_ban(raw_owner_prompt):
        try:
            raw_owner_prompt = _read_repo_file(_CONTROL_PLANE_ROOT, prompt_path).strip()
        except (FileNotFoundError, OSError):
            pass
    baseline_prompt = extract_zh_owner_prompt(raw_owner_prompt)
    if _contains_release_approval_ban(baseline_prompt):
        raise ValueError(
            f"Owner {owner_id} baseline prompt contains legacy non-approving / AIMBA_RELEASE_APPROVAL ban "
            f"clause even after control-plane fallback ({prompt_path})"
        )

    role = spec["role"]
    is_chief = bool(spec.get("is_chief_owner"))

    prior_block = _build_stage1_prior_approvals_block(prior_module_approvals)

    roster_block = ""
    if not is_chief:
        roster_block = _build_stage1_roster_block(
            owner_id,
            config,
            release_sha=release_sha,
            changed_files=changed_files,
            impacted_owners=impacted_owners,
            owner_statuses=owner_statuses,
            prior_module_approvals=prior_module_approvals,
        )

    pr_list = ", ".join(f"#{n}" for n in pr_numbers) if pr_numbers else "（无）"
    scope_result = (
        scope_owner_review_context(owner_id, config, changed_files=changed_files, diff_summary=diff_summary)
        if domain_scoped
        else None
    )
    effective_files = scope_result.scoped_changed_files if scope_result is not None else changed_files
    effective_diff = scope_result.scoped_diff_summary if scope_result is not None else diff_summary
    files_preview = "\n".join(f"- `{sanitize_path_for_prompt(f)}`" for f in effective_files[:80])
    if len(effective_files) > 80:
        files_preview += f"\n- ...（另有 {len(effective_files) - 80} 个文件）"
    if scope_result is not None and scope_result.cross_module_overview:
        files_preview = f"{scope_result.cross_module_overview}\n{files_preview}"

    baseline_only_block = ""
    if baseline_only and not partial_batch:
        baseline_only_block = (
            "### 仅基线复审模式（0 个新增候选 PR）\n"
            "- 所有新入列候选 PR 已剔除，当前 `release_sha` 仅等于已集成基线；仍按同等 Owner 审查标准执行。\n"
            "- 若已集成基线无真实缺陷或未核实高风险，输出 `verdict: APPROVE`、`rejected_prs: none`；"
            "若存在真实缺陷，输出 `verdict: REJECT` 并在 `rejected_prs` 列出精确正向 PR 编号（严禁 `REJECT` 配 `none` 或 `[]`）。\n\n"
        )

    partial_batch_block = ""
    if partial_batch:
        src_branch = sanitize_path_for_prompt(str(source_release_branch).strip())
        partial_batch_block = (
            "### 前缀小批增量晋升模式\n"
            f"- 本次为授权前缀小批增量晋升（`--max-commits` / `AIMBA_MAX_COMMITS_PER_BATCH`）：`{release_branch}`（`{release_sha}`）为 `{src_branch}` 的严格前缀切片。\n"
            f"- 审阅范围严格限定于 `main..{release_sha}` 及上方包含 PR；切勿仅因 `{src_branch}` 包含后续提交或 `{release_branch}` 滞后于 `{src_branch}` 顶端而 `REJECT`。\n"
            "- 技术、架构、安全、CI 与契约门禁仍严格执行；若批次内 PR 存在真实缺陷，输出 `verdict: REJECT` 并在 `rejected_prs` 列出精确正向 PR 编号（严禁 `REJECT` 配 `none` 或 `[]`）。\n\n"
        )

    effective_scope_fp = domain_scope_fingerprint
    if not is_chief and effective_scope_fp is None and base_sha:
        effective_scope_fp = compute_owner_domain_scope_fingerprint(
            repo_root,
            owner_id,
            config,
            base_sha=base_sha,
            release_sha=release_sha,
            changed_files=changed_files,
            repo=norm_repo,
        )
    if pr_candidate_mode:
        diff_ref = f"`{base_sha}..{release_sha}`" if base_sha else f"PR HEAD `{release_sha}`"
        pr_context_line = (
            f"- 列车背景：单 PR 合入前预审 — PR {pr_list} 为面向基准分支 `{release_branch}` 的未合入 `OPEN` 候选 PR。"
            f"请严格审阅该 PR diff（{diff_ref}）并将 `release_sha` 原样绑定至 `{release_sha}`；"
            f"切勿期待 `{release_branch}` 指向 `{release_sha}`，也切勿因 `{release_branch}` 已向前推进而 `REJECT`。\n\n"
        )
        header_block = (
            "## 候选范围与变更\n"
            f"- 审阅模式：单 PR 合入前预审\n"
            + (f"- 目标仓库：`{norm_repo}`\n" if norm_repo else "")
            + f"- 目标基准分支：`{release_branch}`\n"
            f"- PR 候选 HEAD SHA（将 `release_sha` 原样绑定至此未合入 PR 提交，切勿因 `{release_branch}` 已向前推进而拒收）：`{release_sha}`\n"
            + (f"- 精确 Diff 范围（`base..head`）：`{base_sha}..{release_sha}`\n" if base_sha else "")
            + (
                f"- 领域范围指纹（`base..head`）：`{effective_scope_fp}`\n"
                if (not is_chief and effective_scope_fp)
                else ""
            )
            + f"- 包含 PR：{pr_list}\n\n"
            + pr_context_line
        )
    else:
        header_block = (
            "## 候选范围与变更\n"
            + (f"- 目标仓库：`{norm_repo}`\n" if norm_repo else "")
            + f"- 候选分支：`{release_branch}`\n"
            f"- 候选 HEAD SHA（必须原样匹配）：`{release_sha}`\n"
            + (f"- 精确 Diff 范围（`base..head`）：`{base_sha}..{release_sha}`\n" if base_sha else "")
            + (
                f"- 领域范围指纹（`base..head`）：`{effective_scope_fp}`\n"
                if (not is_chief and effective_scope_fp)
                else ""
            )
            + f"- 包含 PR：{pr_list}\n\n"
            + f"{_build_release_train_context_line(release_branch=release_branch, pr_numbers=pr_numbers, integrated_pr_numbers=integrated_pr_numbers, baseline_only=baseline_only, partial_batch=partial_batch, source_release_branch=source_release_branch)}"
        )
    mission_block = build_v4_mission_block(owner_id=owner_id, role=role, is_chief=is_chief)
    v4_protocol_block = build_v4_review_protocol_block(is_chief=is_chief)
    rmc_repo = norm_repo or "oahcom/AiMemoryBrainArchitecture"
    rmc_base = base_sha or trusted_ref or "main"
    rmc_scope_block = (
        "### Rmc 仓库只读核查入口（按需取证）\n"
        f"- 设备与仓库：`vm-43-ubuntu` / `{rmc_repo}`\n"
        f"- 只读入口：内联信息不足时，按需通过 Rmc 只读工具（`exec_command`、`read`、`search`）执行 "
        f"`gh api repos/{rmc_repo}/compare/{rmc_base}...{release_sha}`、`gh pr view`、`gh issue view` "
        f"或工作区 `git diff {rmc_base}..{release_sha}` 核查原始代码与 CI 日志；若内联证据已充分，无需额外探索。\n\n"
    )
    scope_tail_block = f"{rmc_scope_block}{baseline_only_block}{partial_batch_block}"
    output_contract_block = (
        "## 输出格式\n"
        "在回复末尾直接以纯文本顶格输出以下唯一裁决块（每行 `key: value` 必须位于第 0 列，严禁包裹在 Markdown 代码块或 `>` 引用块中；"
        "完全省略 `session_id` 字段，切勿编造 UUID，可信调度器会自动绑定你的已校验 `session_id`）：\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner_id}\n"
        f"release_sha: {release_sha}\n"
        "verdict: APPROVE | REJECT | UNKNOWN\n"
        "rejected_prs: <REJECT 时填逗号分隔的精确 PR 编号，不可归因整批阻断填 batch_block，其余情况填 none>\n"
        "summary: <2–4 句紧凑中文说明：先写业务意图，再给出具体 file:line 与证据依据（UNKNOWN 时指明缺失证据）>\n"
    )
    core_footer_block = f"{v4_protocol_block}\n\n{output_contract_block}"
    diff_cap = 2000 if (slim_prompt or base_sha) else 6000
    effective_diff_body = effective_diff[:diff_cap]
    if base_sha and not effective_diff_body.strip():
        effective_diff_body = (
            f"（精简提示词：按需直接核查精确 git 范围 `{base_sha}..{release_sha}` 及包含 PR {pr_list}，原始 diff 已省略。）"
        )
    files_header = (
        f"### 变更文件（`{base_sha}..{release_sha}`）\n"
        if (pr_candidate_mode and base_sha)
        else f"### 变更文件（`main..{release_branch}`）\n"
    )
    budget_result = enforce_owner_prompt_byte_budget(
        mission_block=mission_block, global_contract=global_contract, baseline_prompt=baseline_prompt,
        header_block=header_block, roster_block=roster_block, prior_block=prior_block,
        files_header=files_header, files_body=files_preview,
        diff_header="### Diff 摘要\n", diff_body=effective_diff_body,
        core_footer_block=core_footer_block, scope_tail_block=scope_tail_block, wrap_rules_tag=True,
    )
    prompt_text = budget_result.prompt_text
    if scope_result is not None:
        log_domain_prompt_scope(scope_result, prompt_text, budget_result=budget_result)
    return prompt_text


def build_pr_review_prompt(
    *,
    repo: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    changed_files: Sequence[str],
    pr_title: str = "",
    impacted_owners: Sequence[str] = (),
) -> str:
    """Build a slim, drift-free Layer 1 PR review prompt shared by release-train and opt-in preflight CLI."""
    files_list = "\n".join(f"- `{sanitize_path_for_prompt(f)}`" for f in changed_files[:80])
    if len(changed_files) > 80:
        files_list += f"\n- ... (+{len(changed_files) - 80} more files)"
    if not files_list:
        files_list = "- (none)"
    owners_line = ", ".join(f"Owner {o}" for o in impacted_owners) if impacted_owners else "(none)"
    title_line = f"- Title: {sanitize_path_for_prompt(pr_title)}\n" if pr_title else ""
    return (
        f"# Layer 1 Independent PR Review — {repo} PR #{pr_number}\n"
        f"{title_line}"
        f"- Exact Diff Range (`base..head`): `{base_sha}..{head_sha}`\n"
        f"- Candidate HEAD SHA (must match verbatim): `{head_sha}`\n"
        f"- Impacted Stage 1 Owners: {owners_line}\n\n"
        f"## Changed Files ({len(changed_files)})\n"
        f"{files_list}\n\n"
        "## Review Rules (Slim Prompt — Inspect Exact `base..head` Range)\n"
        "- Inspect the exact commit range above directly; raw diffs are intentionally omitted to keep signal high.\n"
        "- Cross-Repo Business-Domain Responsibility: verify invariants, callers, tests, and contracts across the full repo.\n"
        "- Anti-Over-Engineering & Anti-Scaffolding Gate: flag ONLY P1 structural complexity, unnecessary scaffolding, "
        "dead abstractions, patch-on-patch workarounds, or duplicated retry/account-switching logic (retries stay in `so-mcp`); "
        "do NOT block on style NITs.\n"
        "- Cite exact file paths, symbols, or line invariants for any finding.\n"
        "- Output clear `VERDICT: APPROVE` or `VERDICT: REQUEST_CHANGES` bound to `head_sha`.\n"
    )


def _parse_single_approval_block_with_code(
    body: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str, str]:
    fields: dict[str, str] = {}
    extra_lines: list[str] = []
    seen_non_kv_after_fields = False
    for line in body.splitlines():
        if not line.strip():
            continue
        m = KV_RE.match(line)
        if not m:
            extra_lines.append(line)
            if fields:
                seen_non_kv_after_fields = True
            continue
        key = m.group(1).strip().lower()
        if key not in _ALLOWED_APPROVAL_KEYS:
            return (
                None,
                f"Owner {expected_owner}: unknown field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
                BUG_CODE_MALFORMED_APPROVAL_BLOCK,
            )
        if key in fields:
            return (
                None,
                f"Owner {expected_owner}: duplicate field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
                BUG_CODE_MALFORMED_APPROVAL_BLOCK,
            )
        if seen_non_kv_after_fields:
            extra_lines.append(line)
            continue
        fields[key] = m.group(2).strip() if key == "summary" else m.group(2).strip().strip("`")

    trusted_session_id = (expected_session_id or "").strip()
    if require_expected_session_id and not trusted_session_id:
        return (
            None,
            f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)",
            BUG_CODE_BINDING_PROTOCOL_ERROR,
        )
    required_keys = (
        _ALLOWED_APPROVAL_KEYS - {"session_id"}
        if trusted_session_id
        else _ALLOWED_APPROVAL_KEYS
    )
    missing_keys = sorted(required_keys - set(fields.keys()))
    if missing_keys:
        return (
            None,
            f"Owner {expected_owner}: missing required field(s) {', '.join(missing_keys)} "
            f"in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
            BUG_CODE_MALFORMED_APPROVAL_BLOCK,
        )

    owner = fields["owner"].upper()
    sha = fields["release_sha"]
    session_id_omitted = "session_id" not in fields
    session_id = fields.get("session_id", "")
    verdict = fields["verdict"].upper()
    summary = fields["summary"].strip()

    if owner != expected_owner.upper():
        return None, f"Owner mismatch: expected {expected_owner}, got {owner!r}", BUG_CODE_BINDING_PROTOCOL_ERROR
    if sha != expected_sha:
        return (
            None,
            f"Owner {expected_owner}: release_sha mismatch ({sha!r} != {expected_sha!r})",
            BUG_CODE_BINDING_PROTOCOL_ERROR,
        )
    session_id_placeholder = session_id.strip().lower() in {"not_available", "n/a", "auto"}
    if trusted_session_id:
        if session_id_omitted or session_id_placeholder:
            session_id = trusted_session_id
        elif session_id != trusted_session_id:
            return (
                None,
                f"Owner {expected_owner}: session_id mismatch ({session_id!r} != dispatcher {trusted_session_id!r})",
                BUG_CODE_BINDING_PROTOCOL_ERROR,
            )
    elif not session_id or session_id.startswith("<") or session_id_placeholder:
        return None, f"Owner {expected_owner}: missing valid session_id", BUG_CODE_BINDING_PROTOCOL_ERROR
    if verdict == VERDICT_UNKNOWN:
        if not summary:
            return (
                None,
                f"Owner {expected_owner}: explicit UNKNOWN verdict missing evidence-gap summary (Fail-Closed)",
                BUG_CODE_EXPLICIT_UNKNOWN_VERDICT,
            )
        return (
            None,
            f"Owner {expected_owner}: explicit UNKNOWN verdict (Fail-Closed): {summary}",
            BUG_CODE_EXPLICIT_UNKNOWN_VERDICT,
        )
    if verdict not in ("APPROVE", "REJECT"):
        return None, f"Owner {expected_owner}: invalid verdict {verdict!r}", BUG_CODE_INVALID_VERDICT_TOKEN
    if not summary:
        return (
            None,
            f"Owner {expected_owner}: empty summary in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
            BUG_CODE_MALFORMED_APPROVAL_BLOCK,
        )

    if verdict == "APPROVE":
        normalized_summary = " ".join("".join(c for c in summary.lower() if not unicodedata.category(c).startswith(("P", "S"))).split())
        boilerplate_summaries = {"ok", "lgtm", "looks good", "looks good to me", "approved", "approve", "pass", "passed", "good", "fine", "yes", "ship it", "none", "na"}
        if normalized_summary in boilerplate_summaries or len(re.sub(r"\s", "", summary.replace("`", ""))) < 12:
            return None, f"Owner {expected_owner}: summary must cite concrete review rationale (boilerplate/too short)", BUG_CODE_MALFORMED_APPROVAL_BLOCK

    raw_rejected = fields["rejected_prs"].strip()
    parsed_rejected, is_batch_block, scope_reason = parse_rejection_scope(
        raw_rejected,
        verdict=verdict,
        expected_owner=expected_owner,
    )
    if parsed_rejected is None:
        return None, scope_reason, BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if verdict == "APPROVE" and extra_lines:
        extra_text = "\n".join(extra_lines)
        stripped_extra = strip_code_for_conflict_scan(extra_text, strip_block_markdown=False)
        if (
            _has_owner_body_conflict(stripped_extra)
            or has_outside_body_rejection_conflict(stripped_extra)
            or _has_outside_backtick_verdict_line_conflict(extra_text)
        ):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in approval block (Fail-Closed)", BUG_CODE_CONFLICTING_VERDICT
    if verdict == "APPROVE" and _summary_has_body_conflict(summary):
        return (
            None,
            f"Owner {expected_owner}: conflicting rejection phrase in summary (Fail-Closed)",
            BUG_CODE_CONFLICTING_VERDICT,
        )

    return (
        OwnerApproval(
            owner=owner,
            release_sha=sha,
            session_id=session_id,
            verdict=verdict,
            rejected_prs=parsed_rejected,
            summary=summary,
            batch_block=is_batch_block,
        ),
        "OK",
        "",
    )


def _parse_single_approval_block(
    body: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str]:
    item, reason, _code = _parse_single_approval_block_with_code(
        body,
        expected_owner=expected_owner,
        expected_sha=expected_sha,
        expected_session_id=expected_session_id,
        require_expected_session_id=require_expected_session_id,
    )
    return item, reason


def _collect_approval_candidates(
    auth_text: str, block_auth_text: str, tf_match: Any | None, closed_fenced_inners: Sequence[str] = (),
    *,
    expected_owner: str, expected_sha: str, ignore_other_target_blocks: bool,
) -> tuple[list[str], list[str], bool]:
    """Collect all authoritative unfenced and fenced approval block bodies into one unified list."""
    def _select(src: str) -> list[re.Match[str]]:
        found = list(APPROVAL_BLOCK_RE.finditer(src))
        if ignore_other_target_blocks:
            return filter_target_approval_matches(found, expected_owner=expected_owner, expected_sha=expected_sha)
        return found

    body_matches = _select(auth_text)
    block_clean_matches = (
        _select(mask_inline_backticks_preserving_offsets(block_auth_text))
        if body_matches else []
    )
    use_block_clean = len(block_clean_matches) == len(body_matches)
    candidate_bodies = [
        block_auth_text[block_clean_matches[i].start("body"):block_clean_matches[i].end("body")]
        if use_block_clean else m.group("body")
        for i, m in enumerate(body_matches)
    ]
    fenced_inners: list[str] = []
    used_trailing_fence = False
    fenced_sources = closed_fenced_inners if (tf_match is not None or body_matches) else ()
    last_idx = len(fenced_sources) - 1
    for idx, inner in enumerate(fenced_sources):
        if any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
            continue
        fenced_matches = _select(inner)
        if not fenced_matches:
            continue
        candidate_bodies.extend(m.group("body") for m in fenced_matches)
        fenced_inners.append(inner)
        if tf_match is not None and idx == last_idx:
            used_trailing_fence = True
    return candidate_bodies, fenced_inners, used_trailing_fence


def _has_outside_approval_conflict(auth_text: str, block_auth_text: str, fenced_inners: Sequence[str]) -> bool:
    """Uniformly scan all authoritative prose outside approval blocks for conflicting rejection signals."""
    outside_text = APPROVAL_BLOCK_RE.sub("", auth_text)
    block_outside = outside_text if block_auth_text is auth_text else APPROVAL_BLOCK_RE.sub("", block_auth_text)
    inner_outside = "\n".join(APPROVAL_BLOCK_RE.sub("", src) for src in fenced_inners)
    block_conflict_scan = strip_code_for_conflict_scan(block_outside, strip_block_markdown=False)
    return (
        has_outside_body_rejection_conflict(outside_text)
        or (bool(inner_outside) and has_outside_body_rejection_conflict(inner_outside))
        or _has_outside_backtick_verdict_line_conflict(block_outside)
        or _has_outside_backtick_verdict_line_conflict(inner_outside)
        or (block_conflict_scan != outside_text and has_outside_body_rejection_conflict(block_conflict_scan))
    )


def _parse_owner_approval_with_code(
    text: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
    require_eleven_questions: bool = False,
    ignore_other_target_blocks: bool = False,
) -> tuple[OwnerApproval | None, str, str]:
    """Strictly parse authoritative `AIMBA_RELEASE_APPROVAL` block(s); Fail-Closed on code/quote spoofing, malformed blocks, or conflict."""
    if require_expected_session_id and not (expected_session_id and expected_session_id.strip()):
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)", BUG_CODE_BINDING_PROTOCOL_ERROR

    raw_text = text or ""
    fenced_scan = scan_authoritative_fenced_approvals(raw_text) if require_expected_session_id else None
    pre_tf = fenced_scan.trailing if fenced_scan is not None else None
    auth_text, block_auth_text, aborted_unclosed = strip_non_authoritative_both_with_meta(
        raw_text[:pre_tf.start()] if pre_tf is not None else raw_text
    )
    auth_text = strip_approval_wrapper_tags(auth_text)
    block_auth_text = strip_approval_wrapper_tags(
        block_auth_text,
        preserve_inline_backticks=True,
        mask_fn=mask_inline_backticks_preserving_offsets,
    )
    tf_match = pre_tf if (require_expected_session_id and not aborted_unclosed) else None
    closed_fenced_inners = fenced_scan.closed_inners if fenced_scan is not None else ()
    candidate_bodies, fenced_inners, used_trailing_fence = _collect_approval_candidates(
        auth_text, block_auth_text, tf_match, closed_fenced_inners,
        expected_owner=expected_owner, expected_sha=expected_sha, ignore_other_target_blocks=ignore_other_target_blocks,
    )
    if not candidate_bodies:
        if _has_owner_body_conflict(strip_code_for_conflict_scan(block_auth_text, strip_block_markdown=False)):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
        return None, f"Owner {expected_owner}: missing authoritative AIMBA_RELEASE_APPROVAL block", BUG_CODE_MISSING_APPROVAL_BLOCK

    parsed_blocks: list[OwnerApproval] = []
    for body_slice in candidate_bodies:
        item, reason, code = _parse_single_approval_block_with_code(
            body_slice,
            expected_owner=expected_owner,
            expected_sha=expected_sha,
            expected_session_id=expected_session_id,
            require_expected_session_id=require_expected_session_id,
        )
        if item is None:
            if (
                "summary must cite concrete review rationale" in reason
                or code == BUG_CODE_EXPLICIT_UNKNOWN_VERDICT
            ):
                return None, reason, code
            return None, f"Owner {expected_owner}: malformed/conflicting AIMBA_RELEASE_APPROVAL block ({reason})", code
        parsed_blocks.append(item)

    verdicts = {b.verdict for b in parsed_blocks}
    if len(verdicts) > 1:
        return None, f"Owner {expected_owner}: conflicting AIMBA_RELEASE_APPROVAL blocks ({sorted(verdicts)})", BUG_CODE_CONFLICTING_VERDICT

    chosen = parsed_blocks[-1]
    if chosen.verdict == "APPROVE" and _has_outside_approval_conflict(auth_text, block_auth_text, fenced_inners):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
    if require_eleven_questions:
        eq_prefix = _extract_eleven_questions_prefix(
            raw_text, tf_match=tf_match, used_trailing_fence=used_trailing_fence,
            ignore_other_target_blocks=ignore_other_target_blocks,
            expected_owner=expected_owner, expected_sha=expected_sha, mask_fn=mask_inline_backticks_preserving_offsets,
        )
        ok_q, q_reason = validate_eleven_questions_reply(eq_prefix, expected_owner=expected_owner, pre_sliced=True)
        if not ok_q:
            return None, q_reason, BUG_CODE_ELEVEN_QUESTIONS

    return chosen, "OK", ""


def parse_owner_approval(
    text: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
    require_eleven_questions: bool = False,
) -> tuple[OwnerApproval | None, str]:
    """Strictly parse authoritative `AIMBA_RELEASE_APPROVAL` block(s); Fail-Closed on code/quote spoofing, malformed blocks, or conflict."""
    parsed, reason, _code = _parse_owner_approval_with_code(
        text,
        expected_owner=expected_owner,
        expected_sha=expected_sha,
        expected_session_id=expected_session_id,
        require_expected_session_id=require_expected_session_id,
        require_eleven_questions=require_eleven_questions,
    )
    return parsed, reason


_ORIGINAL_PARSE_OWNER_APPROVAL = parse_owner_approval


def parse_owner_approval_tristate(
    text: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
    require_eleven_questions: bool = False,
    ignore_other_target_blocks: bool = False,
) -> tuple[OwnerApproval, str]:
    """Tri-state approval parser: always returns APPROVE, REJECT (business), or UNKNOWN (classified as bug).

    Never returns None; any missing block, malformed field, invalid verdict token,
    conflicting declaration, or binding/protocol error yields an explicit `OwnerApproval`
    with `verdict="UNKNOWN"`, `verdict_classification="bug"`, `is_bug=True`, and a
    machine-readable `bug_code` (Fail-Closed).
    """
    if parse_owner_approval is _ORIGINAL_PARSE_OWNER_APPROVAL:
        parsed, reason, structured_code = _parse_owner_approval_with_code(
            text,
            expected_owner=expected_owner,
            expected_sha=expected_sha,
            expected_session_id=expected_session_id,
            require_expected_session_id=require_expected_session_id,
            require_eleven_questions=require_eleven_questions,
            ignore_other_target_blocks=ignore_other_target_blocks,
        )
    else:
        parsed, reason = parse_owner_approval(
            text,
            expected_owner=expected_owner,
            expected_sha=expected_sha,
            expected_session_id=expected_session_id,
            require_expected_session_id=require_expected_session_id,
            require_eleven_questions=require_eleven_questions,
        )
        structured_code = ""
    if parsed is not None:
        return parsed, reason
    unknown = OwnerApproval(
        owner=str(expected_owner or "").strip().upper(),
        release_sha=str(expected_sha or "").strip(),
        session_id=str(expected_session_id or "").strip(),
        verdict=VERDICT_UNKNOWN,
        rejected_prs=(),
        summary=reason,
        batch_block=False,
        verdict_classification=VERDICT_CLASSIFICATION_BUG,
        bug_code=classify_unknown_bug_code(reason, structured_code=structured_code),
    )
    return unknown, reason
