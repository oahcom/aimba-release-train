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
        _FENCE_LINE_RE, _strip_non_authoritative_text, build_eleven_questions_prompt_block,
        extract_zh_owner_prompt, mask_inline_backticks_preserving_offsets, strip_code_for_conflict_scan,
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
        _FENCE_LINE_RE, _strip_non_authoritative_text, build_eleven_questions_prompt_block,
        extract_zh_owner_prompt, mask_inline_backticks_preserving_offsets, strip_code_for_conflict_scan,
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
    from scripts.ci._release_approval_fence import strip_approval_wrapper_tags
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
    from _release_approval_fence import strip_approval_wrapper_tags  # type: ignore[no-redef]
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
    mission_block = build_v4_mission_block(owner_id=owner_id, role=role, is_chief=is_chief)
    v4_protocol_block = build_v4_review_protocol_block(is_chief=is_chief)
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
        f"{v4_protocol_block}"
        f"## Baseline Noise & Legacy Process Scope (Non-Blocking)\n"
        f"- Strict Scope Limit: The baseline-noise exemptions below apply ONLY to pre-existing historical noise completely unrelated to this batch's diff (`base..release_sha`).\n"
        f"- Fail-Closed Hard Floor: ANY security, contract, gate/CI, invariant, or P1 structural complexity defect introduced or touched by this batch (including any P0/P1 defect excused under a \"legacy\" or \"pre-existing\" label) MUST still trigger a strict Fail-Closed `REJECT`.\n"
        f"- Pre-existing `main`-baseline failures on non-required workflows completely unrelated to this batch's diff (such as `Repository hygiene` legacy `AID-2027-018` `prompt_file_bytes` or `Work Item manifest schema` with `regressions: 0`) are NOT regressions introduced by the candidate and MUST NOT be used as grounds for `REJECT` when all required repository CI checks pass (as enforced by branch protection / GitHub Actions).\n"
        f"- Do NOT `REJECT` already-integrated PRs solely for minor historical reviewer formatting variations (e.g. `VERDICT: APPROVE` vs `Final Verdict: APPROVE`) when `so-mcp` records show genuine independent approval.\n"
        f"- Separate Conditional Process Exemption (Stage 1): Do NOT `REJECT` in Stage 1 solely for missing a separate pre-train cross-owner sign-off memo when both impacted Owners are independently reviewing this exact candidate in Stage 1/Stage 2 and no technical conflict exists.\n"
        f"- Pre-Gate Machine Evidence Verification: `verify_review_evidence` has ALREADY machine-verified all included PRs' review evidence, exact HEAD SHA bindings, and worker/reviewer independence before entering this Owner Gate.\n"
        f"- Non-ChatGPT Worker Sessions: `worker_session` identifiers matching `NON_CHATGPT_WORKER_RE` (`gemini-*` / `opencode-*`, pattern `^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{{2,63}}$`) are authorized, policy-compliant worker identifiers (not ChatGPT `so-mcp` UUIDs); do NOT `REJECT` because a PR's `worker_session` uses a compliant `gemini-*` or `opencode-*` identifier.\n"
        f"- Release-Branch HEAD Drift & Historical Ejection Comments (Non-Blocking): Remote `release/*` branch HEAD advancement/drift after `release_sha` was snapshotted, as well as historical release-train ejection or retry comments on the PR/issue, are normal release-train scheduling dynamics and MUST NOT be used as grounds for `REJECT`; evaluate strictly the exact frozen git diff range (`base..release_sha`) and current candidate code/contracts.\n\n"
        f"## Trusted Session ID Handling\n"
        f"Omit `session_id` completely from the `AIMBA_RELEASE_APPROVAL:` block. Never fabricate a session UUID; the trusted dispatcher binds your verified `session_id` automatically.\n\n"
        f"{baseline_only_block}"
        f"{partial_batch_block}"
        f"{build_eleven_questions_prompt_block(release_sha=release_sha, trusted_ref=trusted_ref)}"
        f"## Mandatory Output Contract\n"
        f"Evaluate cross-PR semantic conflicts, domain/architecture invariants, "
        f"test blind spots, reversibility, and scope fidelity within your authority. "
        f"End your response with the exact machine-verifiable block as raw plain text "
        f"(emit each `key: value` line directly at column 0 in plain text, without Markdown code fences or '>' quote prefixes):\n\n"
        f"AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner_id}\n"
        f"release_sha: {release_sha}\n"
        f"verdict: APPROVE | REJECT | UNKNOWN\n"
        f"rejected_prs: <comma-separated PR numbers if REJECT, or batch_block for unattributable whole-batch block, else none>\n"
        f"summary: <2-4 concise sentences: business intent first, then concrete evidence/file:line rationale (or missing evidence if UNKNOWN)>\n"
    )
    diff_cap = 2000 if (slim_prompt or base_sha) else 6000
    effective_diff_body = effective_diff[:diff_cap]
    if base_sha and not effective_diff_body.strip():
        effective_diff_body = (
            f"(Slim prompt: inspect exact git range `{base_sha}..{release_sha}` and Included PRs {pr_list}; "
            "raw diff intentionally omitted.)"
        )
    files_header = f"## Changed Files (`{base_sha}..{release_sha}`)\n" if (pr_candidate_mode and base_sha) else f"## Changed Files (`main..{release_branch}`)\n"
    budget_result = enforce_owner_prompt_byte_budget(
        mission_block=mission_block, global_contract=global_contract, baseline_prompt=baseline_prompt,
        header_block=header_block, roster_block=roster_block, prior_block=prior_block,
        files_header=files_header, files_body=files_preview,
        diff_header="## Diff Summary\n", diff_body=effective_diff_body, core_footer_block=core_footer_block,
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
    pre_tf = _TRAILING_FENCED_APPROVAL_RE.search(raw_text) if require_expected_session_id else None
    auth_text, block_auth_text, aborted_unclosed = strip_non_authoritative_both_with_meta(
        raw_text[:pre_tf.start()] if pre_tf is not None else raw_text
    )
    auth_text = strip_approval_wrapper_tags(auth_text)
    block_auth_text = strip_approval_wrapper_tags(
        block_auth_text,
        preserve_inline_backticks=True,
        mask_fn=mask_inline_backticks_preserving_offsets,
    )
    matches = list(APPROVAL_BLOCK_RE.finditer(auth_text))
    if ignore_other_target_blocks:
        matches = filter_target_approval_matches(matches, expected_owner=expected_owner, expected_sha=expected_sha)
    used_trailing_fence = False
    tf_match: re.Match[str] | None = None
    if not matches and require_expected_session_id and not aborted_unclosed:
        tf_match = pre_tf
        if tf_match is not None:
            inner = tf_match.group("inner")
            if not any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
                matches = list(APPROVAL_BLOCK_RE.finditer(inner))
                if ignore_other_target_blocks:
                    matches = filter_target_approval_matches(matches, expected_owner=expected_owner, expected_sha=expected_sha)
                used_trailing_fence = bool(matches)
    if not matches:
        if _has_owner_body_conflict(strip_code_for_conflict_scan(block_auth_text, strip_block_markdown=False)):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
        return None, f"Owner {expected_owner}: missing authoritative AIMBA_RELEASE_APPROVAL block", BUG_CODE_MISSING_APPROVAL_BLOCK

    block_clean_matches = (
        list(APPROVAL_BLOCK_RE.finditer(mask_inline_backticks_preserving_offsets(block_auth_text)))
        if not used_trailing_fence else []
    )
    use_block_clean_bodies = not used_trailing_fence and len(block_clean_matches) == len(matches)
    parsed_blocks: list[OwnerApproval] = []
    for idx_m, m in enumerate(matches):
        body_slice = (
            block_auth_text[block_clean_matches[idx_m].start("body"):block_clean_matches[idx_m].end("body")]
            if use_block_clean_bodies else m.group("body")
        )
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
    if chosen.verdict == "APPROVE":
        outside_text = auth_text if used_trailing_fence else APPROVAL_BLOCK_RE.sub("", auth_text)
        block_outside = outside_text if block_auth_text is auth_text else (block_auth_text if used_trailing_fence else APPROVAL_BLOCK_RE.sub("", block_auth_text))
        inner_outside = APPROVAL_BLOCK_RE.sub("", tf_match.group("inner")) if used_trailing_fence and tf_match is not None else ""
        block_conflict_scan = strip_code_for_conflict_scan(block_outside, strip_block_markdown=False)
        if (
            has_outside_body_rejection_conflict(outside_text)
            or (inner_outside and has_outside_body_rejection_conflict(inner_outside))
            or _has_outside_backtick_verdict_line_conflict(block_outside)
            or _has_outside_backtick_verdict_line_conflict(inner_outside)
            or (block_conflict_scan != outside_text and has_outside_body_rejection_conflict(block_conflict_scan))
        ):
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
