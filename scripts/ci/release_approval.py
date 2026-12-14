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
        ALLOWED_ROSTER_STATUSES as _ALLOWED_ROSTER_STATUSES,
        assert_no_orphan_paths,
        build_release_train_context_line as _build_release_train_context_line,
        build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
        build_stage1_roster_block as _build_stage1_roster_block,
        find_orphan_paths,
        map_changed_paths_to_owners,
        sanitize_path_for_prompt,
    )
except ImportError:
    from release_approval_roster import (  # type: ignore[no-redef]
        ALLOWED_ROSTER_STATUSES as _ALLOWED_ROSTER_STATUSES,
        assert_no_orphan_paths,
        build_release_train_context_line as _build_release_train_context_line,
        build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
        build_stage1_roster_block as _build_stage1_roster_block,
        find_orphan_paths,
        map_changed_paths_to_owners,
        sanitize_path_for_prompt,
    )
try:
    from scripts.ci.release_train_drift_gate import (
        compute_owner_domain_scope_fingerprint,
        log_domain_prompt_scope,
        normalize_repo_id,
        scope_owner_review_context,
    )
except ImportError:
    from release_train_drift_gate import (  # type: ignore[no-redef]
        compute_owner_domain_scope_fingerprint,
        log_domain_prompt_scope,
        normalize_repo_id,
        scope_owner_review_context,
    )
try:
    from scripts.ci.release_train_prompt_budget import enforce_owner_prompt_byte_budget
except ImportError:
    from release_train_prompt_budget import enforce_owner_prompt_byte_budget  # type: ignore[no-redef]
try:
    from scripts.ci.release_train_eleven_questions import (
        _strip_non_authoritative_text,
        build_eleven_questions_prompt_block,
        extract_zh_owner_prompt,
        mask_inline_backticks_preserving_offsets,
        strip_non_authoritative_block_markdown,
        validate_eleven_questions_reply,
    )
except ImportError:
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _strip_non_authoritative_text,
        build_eleven_questions_prompt_block,
        extract_zh_owner_prompt,
        mask_inline_backticks_preserving_offsets,
        strip_non_authoritative_block_markdown,
        validate_eleven_questions_reply,
    )
try:
    from scripts.ci.release_train_owner_rejection import parse_rejection_scope
except ImportError:
    from release_train_owner_rejection import parse_rejection_scope  # type: ignore[no-redef]
try:
    from scripts.ci.release_approval_dispatch import (
        DEFAULT_OWNER_RETRY_ATTEMPTS, _DISPATCH_SESSION_RE, _EXPLICIT_NON_RETRYABLE_RE,
        _EXPLICIT_RETRYABLE_TRUE_RE, _OWNER_NON_TRANSIENT_ERROR_RE, _OWNER_TRANSIENT_ERROR_RE,
        _STRUCTURED_SO_MCP_CODE_RE, _call_owner_eval_single_attempt, _is_retryable_owner_eval_error,
        _is_transient_outcome_unknown, _resolve_outcome_unknown_retries, _resolve_owner_eval_timeout,
        dispatch_chatgpt_owner_eval, dispatch_chatgpt_owner_eval_with_session, dispatch_owner_eval_with_retry,
    )
except ImportError:
    from release_approval_dispatch import (  # type: ignore[no-redef]
        DEFAULT_OWNER_RETRY_ATTEMPTS, _DISPATCH_SESSION_RE, _EXPLICIT_NON_RETRYABLE_RE,
        _EXPLICIT_RETRYABLE_TRUE_RE, _OWNER_NON_TRANSIENT_ERROR_RE, _OWNER_TRANSIENT_ERROR_RE,
        _STRUCTURED_SO_MCP_CODE_RE, _call_owner_eval_single_attempt, _is_retryable_owner_eval_error,
        _is_transient_outcome_unknown, _resolve_outcome_unknown_retries, _resolve_owner_eval_timeout,
        dispatch_chatgpt_owner_eval, dispatch_chatgpt_owner_eval_with_session, dispatch_owner_eval_with_retry,
    )
try:
    from scripts.ci._release_approval_verdict import (
        ApprovalGateDecision,
        OwnerApproval,
        VALID_TRI_STATE_VERDICTS,
        VERDICT_APPROVE,
        VERDICT_CLASSIFICATION_APPROVED,
        VERDICT_CLASSIFICATION_BUG,
        VERDICT_CLASSIFICATION_BUSINESS_REJECT,
        VERDICT_REJECT,
        VERDICT_UNKNOWN,
        approval_decision_result_fields,
        build_unknown_bug_diagnostic,
        classify_unknown_bug_code,
        classify_verdict,
        format_approval_blocking_reason,
        verify_all_owner_approvals,
    )
except ImportError:
    from _release_approval_verdict import (  # type: ignore[no-redef]
        ApprovalGateDecision,
        OwnerApproval,
        VALID_TRI_STATE_VERDICTS,
        VERDICT_APPROVE,
        VERDICT_CLASSIFICATION_APPROVED,
        VERDICT_CLASSIFICATION_BUG,
        VERDICT_CLASSIFICATION_BUSINESS_REJECT,
        VERDICT_REJECT,
        VERDICT_UNKNOWN,
        approval_decision_result_fields,
        build_unknown_bug_diagnostic,
        classify_unknown_bug_code,
        classify_verdict,
        format_approval_blocking_reason,
        verify_all_owner_approvals,
    )

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "release-owners.json"
_CONTROL_PLANE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md"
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

APPROVAL_BLOCK_RE = re.compile(
    r"AIMBA_RELEASE_APPROVAL\s*:\s*(?P<body>(?:(?!\s*AIMBA_RELEASE_APPROVAL\s*:)[^\n]*\n?){1,12})",
    re.IGNORECASE,
)
KV_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*?)\s*$")
_ALLOWED_APPROVAL_KEYS = frozenset({"owner", "release_sha", "session_id", "verdict", "rejected_prs", "summary"})
PR_NUM_RE = re.compile(r"#?(\d+)")
_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_TRAILING_FENCED_APPROVAL_RE = re.compile(
    r"(?:^|\n)[ \t]*(`{3,}|~{3,})[a-zA-Z0-9_-]*[ \t]*\n"
    r"(?P<inner>[ \t]*AIMBA_RELEASE_APPROVAL[ \t]*:.*?)\n"
    r"[ \t]*\1[ \t]*\s*\Z",
    re.IGNORECASE | re.DOTALL,
)
_OWNER_BODY_CONFLICT_RE = re.compile(
    r"(?:^\s*(?:[#>*_\-\s]*)(?:final[\s_-]+verdict|verdict|decision|status|conclusion|最终裁决|裁决|结论)[*_\s]*[:：][*_\s]*(?:REJECT|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|BLOCK|FAIL)\b"
    r"|\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|accept_with_changes|changes_requested)\b"
    r"|不予批准|不能批准|不予通过|拒绝合入|驳回发布)",
    re.IGNORECASE | re.MULTILINE,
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


def strip_non_authoritative_markdown(text: str) -> str:
    """Strip non-authoritative Markdown/HTML constructs so quoted/example text can never forge verdicts."""
    return _strip_non_authoritative_text(text)


def _strip_code_for_conflict_scan(text: str, *, strip_block_markdown: bool = True) -> str:
    """Strip optional block-level non-authoritative markdown and single-line paired inline backticks without truncating on unclosed backticks."""
    s = strip_non_authoritative_block_markdown(text or "") if strip_block_markdown else (text or "")
    n = len(s)
    out: list[str] = []
    i = 0
    while i < n:
        if s[i] == "`":
            j = i
            while j < n and s[j] == "`":
                j += 1
            ticks = j - i
            line_end = s.find("\n", j)
            limit = n if line_end == -1 else line_end
            k = j
            found = -1
            while k < limit:
                if s[k] == "`":
                    m = k
                    while m < limit and s[m] == "`":
                        m += 1
                    if m - k == ticks:
                        found = k
                        break
                    k = m
                else:
                    k += 1
            if found != -1:
                out.append(" ")
                i = found + ticks
                continue
            out.append(s[i:j])
            i = j
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


def _has_owner_body_conflict(text: str, *, strip_block_markdown: bool = True) -> bool:
    """Check for conflicting rejection phrases outside fenced code blocks and single-line paired inline backticks."""
    return bool(_OWNER_BODY_CONFLICT_RE.search(_strip_code_for_conflict_scan(text, strip_block_markdown=strip_block_markdown)))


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


def _read_repo_file(
    repo_root: Path,
    rel_path: str,
    *,
    trusted_ref: str | None = None,
    timeout: float | None = None,
    deadline_monotonic: float | None = None,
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
        run_kw: dict[str, Any] = {
            "cwd": str(repo_root),
            "capture_output": True,
            "text": True,
            "check": True,
        }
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


def load_release_owners(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    return _validate_release_owners_config(data, str(config_path))


def load_release_owners_from_git(
    repo_root: Path,
    ref: str,
    rel_path: str = "scripts/ci/config/release-owners.json",
    *,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Load release-owners.json strictly from a trusted Git ref (e.g. main_sha)."""
    raw = _read_repo_file(
        repo_root, rel_path, trusted_ref=ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
    )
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
            global_contract = _read_repo_file(
                repo_root, DEFAULT_GLOBAL_CONTRACT_PATH, trusted_ref=trusted_ref,
                deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
            ).strip()
        except (FileNotFoundError, subprocess.CalledProcessError):
            global_contract = _GLOBAL_CONTRACT_V2_FALLBACK
    if config.get("schema_version", 1) >= 2 and _is_stale_ai_only_global_contract(global_contract):
        try:
            fallback_global = _read_repo_file(_CONTROL_PLANE_ROOT, effective_global_path).strip()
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
    if pr_candidate_mode:
        stage_label = (
            "FINAL CHIEF RELEASE OWNER SIGN-OFF (Stage 2 — Single-PR Pre-Merge Owner Gate)"
            if is_chief
            else f"MODULE OWNER RELEASE GATE — Owner {owner_id} (Stage 1 — Single-PR Pre-Merge Owner Gate)"
        )
    else:
        stage_label = (
            "FINAL CHIEF RELEASE OWNER SIGN-OFF (Stage 2)"
            if is_chief
            else f"MODULE OWNER RELEASE GATE — Owner {owner_id} (Stage 1)"
        )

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

    pr_list = ", ".join(f"#{n}" for n in pr_numbers) if pr_numbers else "(none)"
    scope_result = (
        scope_owner_review_context(owner_id, config, changed_files=changed_files, diff_summary=diff_summary)
        if domain_scoped
        else None
    )
    effective_files = scope_result.scoped_changed_files if scope_result is not None else changed_files
    effective_diff = scope_result.scoped_diff_summary if scope_result is not None else diff_summary
    files_preview = "\n".join(f"- `{sanitize_path_for_prompt(f)}`" for f in effective_files[:80])
    if len(effective_files) > 80:
        files_preview += f"\n- ... ({len(effective_files) - 80} more files)"
    if scope_result is not None and scope_result.cross_module_overview:
        files_preview = f"{scope_result.cross_module_overview}\n{files_preview}"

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
        src_branch = sanitize_path_for_prompt(str(source_release_branch).strip())
        partial_batch_block = (
            "## Prefix Small-Batch Incremental Promotion Mode\n"
            f"- This run is an authorized prefix small-batch incremental promotion (`--max-commits` / `AIMBA_MAX_COMMITS_PER_BATCH`): `{release_branch}` (`{release_sha}`) is intentionally a strict prefix slice of `{src_branch}`.\n"
            f"- Review scope is strictly `main..{release_sha}` and the `Included PRs` listed above (`release_sha` is the frozen batch HEAD; `{release_branch}` is the staging branch; `{src_branch}` is the full source integration branch).\n"
            f"- Do NOT `REJECT` solely because `{src_branch}` contains additional subsequent commits not yet included in this batch or because `{release_branch}` lags the tip of `{src_branch}`.\n"
            f"- All technical, architectural, security, CI, invariant, and evidence gates on `main..{release_sha}` remain strictly enforced without relaxation.\n"
            "- If any included PR in this batch has a real defect or material unverified risk, output `verdict: REJECT` and cite the exact offending positive PR number(s) from `Included PRs` in `rejected_prs` (which isolates only the offending PR(s) and git-conflicting dependents so unrelated passing PRs can still promote); NEVER output `verdict: REJECT` with `rejected_prs: none` or `[]`.\n\n"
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
            f"- Release Train Context: Single-PR Pre-Merge Owner Gate — PR {pr_list} is an unmerged `OPEN` "
            f"PR candidate targeting base branch `{release_branch}`. Inspect strictly the PR diff ({diff_ref}) "
            f"and bind `release_sha` verbatim to `{release_sha}`; do NOT expect `{release_branch}` to point to "
            f"`{release_sha}` and do NOT reject because `{release_branch}` has moved ahead.\n\n"
        )
        header_block = (
            f"# {stage_label}\n"
            f"- Review Mode: Single-PR Pre-Merge Owner Gate (单 PR 合入前预审)\n"
            f"- Role: Owner {owner_id} — {role}\n"
            + (f"- Target Repository: `{norm_repo}`\n" if norm_repo else "")
            + f"- Target Base Branch: `{release_branch}`\n"
            f"- PR Candidate HEAD SHA (bind `release_sha` verbatim to this PR head commit; this is the unmerged PR branch HEAD, NOT the current tip of `{release_branch}` — do NOT reject because `{release_branch}` has moved ahead): `{release_sha}`\n"
            + (f"- Exact Diff Range (`base..head`): `{base_sha}..{release_sha}`\n" if base_sha else "")
            + (
                f"- Domain Scope Fingerprint (`base..head`): `{effective_scope_fp}`\n"
                if (not is_chief and effective_scope_fp)
                else ""
            )
            + f"- Included PRs: {pr_list}\n\n"
            + pr_context_line
        )
    else:
        header_block = (
            f"# {stage_label}\n"
            f"- Role: Owner {owner_id} — {role}\n"
            + (f"- Target Repository: `{norm_repo}`\n" if norm_repo else "")
            + f"- Candidate Branch: `{release_branch}`\n"
            f"- Candidate HEAD SHA (must match verbatim): `{release_sha}`\n"
            + (f"- Exact Diff Range (`base..head`): `{base_sha}..{release_sha}`\n" if base_sha else "")
            + (
                f"- Domain Scope Fingerprint (`base..head`): `{effective_scope_fp}`\n"
                if (not is_chief and effective_scope_fp)
                else ""
            )
            + f"- Included PRs: {pr_list}\n\n"
            + f"{_build_release_train_context_line(release_branch=release_branch, pr_numbers=pr_numbers, integrated_pr_numbers=integrated_pr_numbers, baseline_only=baseline_only, partial_batch=partial_batch, source_release_branch=source_release_branch)}"
        )
    core_footer_block = (
        f"## Anti-Bias & Independent Verification\n"
        f"- Default stance: skeptical and adversarial; independently review the candidate, NOT a rubber-stamp exercise.\n"
        f"- Do NOT anchor on green CI checks, prior Stage 1 approvals, or another owner's conclusions; independently validate every material claim.\n"
        f"- Independently verify cross-PR semantic conflicts, architecture and security invariants, edge cases, reversibility/rollback safety, and test blind spots.\n"
        f"- Verify that each PR understands and preserves original code design intent, boundary contracts, and defensive guards (or explicitly justifies intentional contract evolution); reject symptom-only patches that silently weaken invariants.\n"
        f"- Cross-Repo Business-Domain Responsibility: path prefixes are baseline trigger signals only, NEVER visibility boundaries; inspect your business domain across the full repository.\n"
        f"- Anti-Over-Engineering & Anti-Scaffolding Gate: block ONLY P1 structural complexity (unnecessary scaffolding, dead abstractions, patch-on-patch workarounds, duplicated retry/account-switching logic that belongs in `so-mcp`); NEVER reject for style or formatting NITs.\n"
        f"- Cite exact repository file paths, symbols, or named invariants in `summary` so the rationale is concrete and auditable.\n"
        f"- Reject and populate exact offending PR numbers in `rejected_prs` if ANY real defect or material unverified risk exists; do not approve on absence of a reproduced failure.\n\n"
        f"## Baseline Noise & Legacy Process Scope (Non-Blocking)\n"
        f"- Strict Scope Limit: The baseline-noise exemptions below apply ONLY to pre-existing historical noise completely unrelated to this batch's diff (`base..release_sha`).\n"
        f"- Fail-Closed Hard Floor: ANY security, contract, gate/CI, invariant, or P1 structural complexity defect introduced or touched by this batch (including any P0/P1 defect excused under a \"legacy\" or \"pre-existing\" label) MUST still trigger a strict Fail-Closed `REJECT`.\n"
        f"- Pre-existing `main`-baseline failures on non-required workflows completely unrelated to this batch's diff (such as `Repository hygiene` legacy `AID-2027-018` `prompt_file_bytes` or `Work Item manifest schema` with `regressions: 0`) are NOT regressions introduced by the candidate and MUST NOT be used as grounds for `REJECT` when the 6 required CI checks pass.\n"
        f"- Do NOT `REJECT` already-integrated PRs solely for minor historical reviewer formatting variations (e.g. `VERDICT: APPROVE` vs `Final Verdict: APPROVE`) when `so-mcp` records show genuine independent approval.\n"
        f"- Separate Conditional Process Exemption (Stage 1): Do NOT `REJECT` in Stage 1 solely for missing a separate pre-train cross-owner sign-off memo when both impacted Owners are independently reviewing this exact candidate in Stage 1/Stage 2 and no technical conflict exists.\n"
        f"- Pre-Gate Machine Evidence Verification: `verify_review_evidence` has ALREADY machine-verified all included PRs' review evidence, exact HEAD SHA bindings, and worker/reviewer independence before entering this Owner Gate.\n"
        f"- Non-ChatGPT Worker Sessions: `worker_session` identifiers matching `NON_CHATGPT_WORKER_RE` (`gemini-*` / `opencode-*`, pattern `^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{{2,63}}$`) are authorized, policy-compliant worker identifiers (not ChatGPT `so-mcp` UUIDs); do NOT `REJECT` because a PR's `worker_session` uses a compliant `gemini-*` or `opencode-*` identifier.\n\n"
        f"## Trusted Session ID Handling\n"
        f"If your own `so-mcp` session UUID is not directly visible in-context, write `session_id: NOT_AVAILABLE`. Never fabricate a session UUID; the trusted dispatcher binds your verified `session_id` automatically.\n\n"
        f"{baseline_only_block}"
        f"{partial_batch_block}"
        f"{build_eleven_questions_prompt_block(release_sha=release_sha, trusted_ref=trusted_ref)}"
        f"## Mandatory Output Contract\n"
        f"Evaluate cross-PR semantic conflicts, domain/architecture invariants, "
        f"test blind spots, reversibility, and scope fidelity within your authority. "
        f"End your response with the exact machine-verifiable block as raw plain text "
        f"(do NOT wrap it in a Markdown code fence such as ```yaml or ```, and do NOT prefix lines with '>'):\n\n"
        f"AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner_id}\n"
        f"release_sha: {release_sha}\n"
        f"session_id: NOT_AVAILABLE (if your own so-mcp UUID is not directly visible in-context; otherwise use the visible UUID)\n"
        f"verdict: APPROVE or REJECT\n"
        f"rejected_prs: <comma-separated PR numbers if REJECT, or batch_block for unattributable whole-batch block, else none>\n"
        f"summary: <concise one-line rationale>\n"
    )
    diff_cap = 2000 if (slim_prompt or base_sha) else 6000
    effective_diff_body = effective_diff[:diff_cap]
    if base_sha and not effective_diff_body.strip():
        effective_diff_body = (
            f"(Slim prompt: inspect exact git range `{base_sha}..{release_sha}` and Included PRs {pr_list}; "
            "raw diff intentionally omitted.)"
        )
    files_header = (
        f"## Changed Files (`{base_sha}..{release_sha}`)\n"
        if (pr_candidate_mode and base_sha)
        else f"## Changed Files (`main..{release_branch}`)\n"
    )
    budget_result = enforce_owner_prompt_byte_budget(
        global_contract=global_contract,
        baseline_prompt=baseline_prompt,
        header_block=header_block,
        roster_block=roster_block,
        prior_block=prior_block,
        files_header=files_header,
        files_body=files_preview,
        diff_header="## Diff Summary\n",
        diff_body=effective_diff_body,
        core_footer_block=core_footer_block,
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


def _parse_single_approval_block(
    body: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str]:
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
            return None, f"Owner {expected_owner}: unknown field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        if key in fields:
            return None, f"Owner {expected_owner}: duplicate field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        if seen_non_kv_after_fields:
            extra_lines.append(line)
            continue
        raw_val = m.group(2).strip()
        fields[key] = raw_val if key == "summary" else raw_val.strip("`")

    missing_keys = sorted(_ALLOWED_APPROVAL_KEYS - set(fields.keys()))
    if missing_keys:
        return None, (
            f"Owner {expected_owner}: missing required field(s) {', '.join(missing_keys)} "
            f"in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        )

    owner = fields["owner"].upper()
    sha = fields["release_sha"]
    session_id = fields["session_id"]
    verdict = fields["verdict"].upper()
    summary = fields["summary"].strip()

    if owner != expected_owner.upper():
        return None, f"Owner mismatch: expected {expected_owner}, got {owner!r}"
    if sha != expected_sha:
        return None, f"Owner {expected_owner}: release_sha mismatch ({sha!r} != {expected_sha!r})"
    trusted_session_id = (expected_session_id or "").strip()
    if require_expected_session_id and not trusted_session_id:
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)"
    session_id_placeholder = session_id.strip().lower() in {"not_available", "n/a", "auto"}
    if trusted_session_id:
        if session_id_placeholder:
            session_id = trusted_session_id
        elif session_id != trusted_session_id:
            return None, f"Owner {expected_owner}: session_id mismatch ({session_id!r} != dispatcher {trusted_session_id!r})"
    elif not session_id or session_id.startswith("<") or session_id_placeholder:
        return None, f"Owner {expected_owner}: missing valid session_id"
    if verdict not in ("APPROVE", "REJECT"):
        return None, f"Owner {expected_owner}: invalid verdict {verdict!r}"
    if not summary:
        return None, f"Owner {expected_owner}: empty summary in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"

    if verdict == "APPROVE":
        normalized_summary = " ".join(
            "".join(char for char in summary.lower() if not unicodedata.category(char).startswith(("P", "S"))).split()
        )
        boilerplate_summaries = {
            "ok", "lgtm", "looks good", "looks good to me", "approved", "approve",
            "pass", "passed", "good", "fine", "yes", "ship it", "none", "na",
        }
        if normalized_summary in boilerplate_summaries or len(re.sub(r"\s", "", summary.replace("`", ""))) < 12:
            return None, f"Owner {expected_owner}: summary must cite concrete review rationale (boilerplate/too short)"

    raw_rejected = fields["rejected_prs"].strip()
    parsed_rejected, is_batch_block, scope_reason = parse_rejection_scope(
        raw_rejected,
        verdict=verdict,
        expected_owner=expected_owner,
    )
    if parsed_rejected is None:
        return None, scope_reason
    if verdict == "APPROVE" and extra_lines and _has_owner_body_conflict("\n".join(extra_lines), strip_block_markdown=False):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in approval block (Fail-Closed)"
    if verdict == "APPROVE":
        _stripped_summary = _strip_code_for_conflict_scan(summary, strip_block_markdown=False)
        _non_code_alnum = "".join(
            ch for ch in _stripped_summary if not ch.isspace() and not unicodedata.category(ch).startswith(("P", "S"))
        )
        if _has_owner_body_conflict(summary, strip_block_markdown=False) or (
            not _non_code_alnum
            and _has_owner_body_conflict(summary.replace("`", ""), strip_block_markdown=False)
        ):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in summary (Fail-Closed)"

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
    )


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
    if require_expected_session_id and not (expected_session_id and expected_session_id.strip()):
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)"

    raw_text = text or ""
    auth_text = strip_non_authoritative_markdown(raw_text)
    matches = list(APPROVAL_BLOCK_RE.finditer(auth_text))
    used_trailing_fence = False
    tf_match: re.Match[str] | None = None
    if not matches and require_expected_session_id:
        tf_match = _TRAILING_FENCED_APPROVAL_RE.search(raw_text)
        if tf_match is not None:
            inner = tf_match.group("inner")
            if not any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
                matches = list(APPROVAL_BLOCK_RE.finditer(inner))
                used_trailing_fence = bool(matches)
    if not matches:
        return None, f"Owner {expected_owner}: missing authoritative AIMBA_RELEASE_APPROVAL block"

    block_clean_all = strip_non_authoritative_block_markdown(raw_text) if not used_trailing_fence else ""
    block_clean_matches = (
        list(APPROVAL_BLOCK_RE.finditer(mask_inline_backticks_preserving_offsets(block_clean_all)))
        if not used_trailing_fence
        else []
    )
    use_block_clean_bodies = not used_trailing_fence and len(block_clean_matches) == len(matches)
    parsed_blocks: list[OwnerApproval] = []
    for idx_m, m in enumerate(matches):
        body_slice = (
            block_clean_all[block_clean_matches[idx_m].start("body"):block_clean_matches[idx_m].end("body")]
            if use_block_clean_bodies
            else m.group("body")
        )
        item, reason = _parse_single_approval_block(
            body_slice,
            expected_owner=expected_owner,
            expected_sha=expected_sha,
            expected_session_id=expected_session_id,
            require_expected_session_id=require_expected_session_id,
        )
        if item is None:
            if "summary must cite concrete review rationale" in reason:
                return None, reason
            return None, f"Owner {expected_owner}: malformed/conflicting AIMBA_RELEASE_APPROVAL block ({reason})"
        parsed_blocks.append(item)

    verdicts = {b.verdict for b in parsed_blocks}
    if len(verdicts) > 1:
        return None, f"Owner {expected_owner}: conflicting AIMBA_RELEASE_APPROVAL blocks ({sorted(verdicts)})"

    chosen = parsed_blocks[-1]
    if chosen.verdict == "APPROVE":
        if used_trailing_fence and tf_match is not None:
            outside_text = raw_text[:tf_match.start()]
        else:
            block_clean = strip_non_authoritative_block_markdown(raw_text)
            masked = mask_inline_backticks_preserving_offsets(block_clean)
            spans = [(bm.start(), bm.end()) for bm in APPROVAL_BLOCK_RE.finditer(masked)]
            if spans:
                parts: list[str] = []
                prev = 0
                _non_summary_keys = frozenset({"owner", "release_sha", "session_id", "verdict", "rejected_prs"})
                for start, end in spans:
                    prefix_chunk = block_clean[prev:start]
                    parts.append(prefix_chunk)
                    if prefix_chunk and not prefix_chunk.endswith("\n"):
                        parts.append("\n")
                    # Omit only the header + first occurrence of non-summary metadata keys; keep summary and any duplicate/extra lines.
                    kept_tail: list[str] = []
                    seen_meta: set[str] = set()
                    in_kv = True
                    for idx, ln in enumerate(block_clean[start:end].splitlines(keepends=True)):
                        if idx == 0:
                            continue
                        if in_kv:
                            if not ln.strip():
                                continue
                            km = KV_RE.match(ln)
                            if km:
                                k_low = km.group(1).strip().lower()
                                if k_low in _non_summary_keys and k_low not in seen_meta:
                                    seen_meta.add(k_low)
                                    continue
                                if k_low == "summary" and "summary" not in seen_meta:
                                    seen_meta.add("summary")
                                    kept_tail.append(ln)
                                    continue
                            in_kv = False
                        kept_tail.append(ln)
                    parts.append("".join(kept_tail))
                    prev = end
                parts.append(block_clean[prev:])
                outside_text = "".join(parts)
            else:
                outside_text = block_clean
        if _has_owner_body_conflict(outside_text, strip_block_markdown=used_trailing_fence):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body"
    if require_eleven_questions:
        if used_trailing_fence and tf_match is not None:
            eq_prefix = strip_non_authoritative_block_markdown(raw_text[:tf_match.start()])
        else:
            block_clean = strip_non_authoritative_block_markdown(raw_text)
            block_matches = list(
                APPROVAL_BLOCK_RE.finditer(mask_inline_backticks_preserving_offsets(block_clean))
            )
            block_start = block_matches[-1].start() if block_matches else 0
            eq_prefix = block_clean[:block_start]
        ok_q, q_reason = validate_eleven_questions_reply(
            eq_prefix, expected_owner=expected_owner, pre_sliced=True
        )
        if not ok_q:
            return None, q_reason

    return chosen, "OK"


def parse_owner_approval_tristate(
    text: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
    require_eleven_questions: bool = False,
) -> tuple[OwnerApproval, str]:
    """Tri-state approval parser: always returns APPROVE, REJECT (business), or UNKNOWN (classified as bug).

    Never returns None; any missing block, malformed field, invalid verdict token,
    conflicting declaration, or binding/protocol error yields an explicit `OwnerApproval`
    with `verdict="UNKNOWN"`, `verdict_classification="bug"`, `is_bug=True`, and a
    machine-readable `bug_code` (Fail-Closed).
    """
    parsed, reason = parse_owner_approval(
        text,
        expected_owner=expected_owner,
        expected_sha=expected_sha,
        expected_session_id=expected_session_id,
        require_expected_session_id=require_expected_session_id,
        require_eleven_questions=require_eleven_questions,
    )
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
        bug_code=classify_unknown_bug_code(reason),
    )
    return unknown, reason
