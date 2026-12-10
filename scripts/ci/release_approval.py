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
import inspect
import os
import re
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_mod = sys.modules.setdefault("release_approval", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_approval") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_approval"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_approval"):
        _scripts_ci_pkg.release_approval = sys.modules["scripts.ci.release_approval"]

try:
    from scripts.ci.release_approval_roster import (
        ALLOWED_ROSTER_STATUSES as _ALLOWED_ROSTER_STATUSES,
        build_release_train_context_line as _build_release_train_context_line,
        build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
        build_stage1_roster_block as _build_stage1_roster_block,
        map_changed_paths_to_owners,
        sanitize_path_for_prompt,
    )
except ImportError:
    from release_approval_roster import (  # type: ignore[no-redef]
        ALLOWED_ROSTER_STATUSES as _ALLOWED_ROSTER_STATUSES,
        build_release_train_context_line as _build_release_train_context_line,
        build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
        build_stage1_roster_block as _build_stage1_roster_block,
        map_changed_paths_to_owners,
        sanitize_path_for_prompt,
    )
try:
    from scripts.ci.release_train_drift_gate import log_domain_prompt_scope, scope_owner_review_context
except ImportError:
    from release_train_drift_gate import log_domain_prompt_scope, scope_owner_review_context  # type: ignore[no-redef]

try:
    from scripts.ci.release_train_owner_rejection import parse_rejection_scope
except ImportError:
    from release_train_owner_rejection import parse_rejection_scope  # type: ignore[no-redef]

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "release-owners.json"
DEFAULT_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/chatgpt-session-contract-v2.en.md"
_GLOBAL_CONTRACT_V2_FALLBACK = (
    "# Global ChatGPT Session Contract v2 (Authoritative Reference)\n"
    "- Contract: `14-ai-development/prompts/global/chatgpt-session-contract-v2.en.md` (ACTIVE; supersedes v1)\n"
    "- Local coding agents (OpenCode / Codex / Claude Code) after `claim_issue.py` and cold-start "
    "`so-mcp` release-train approval sessions are authorized channels. Do NOT report `BLOCKED` "
    "merely because a PR was authored by a local coding agent or dispatched via `so-mcp`.\n"
    "- Verify exact `release_sha` within your Owner authority and output `AIMBA_RELEASE_APPROVAL`."
)

try:
    from scripts.ci.release_approval_parser import (
        APPROVAL_BLOCK_RE,
        KV_RE,
        PR_NUM_RE,
        ApprovalGateDecision,
        OwnerApproval,
        _ALLOWED_APPROVAL_KEYS,
        _FENCE_LINE_RE,
        _HTML_CODE_CLOSE_RE,
        _HTML_COMMENT_CLOSED_RE,
        _HTML_COMMENT_UNCLOSED_RE,
        _HTML_PRE_CLOSE_RE,
        _HTML_PRE_CODE_CLOSED_RE,
        _HTML_PRE_CODE_OPEN_RE,
        _HTML_PRE_CODE_UNCLOSED_RE,
        _OWNER_BODY_CONFLICT_RE,
        _TRAILING_FENCED_APPROVAL_RE,
        _parse_single_approval_block,
        _strip_inline_code_spans,
        _strip_non_authoritative_text,
        parse_owner_approval,
        strip_non_authoritative_markdown,
        verify_all_owner_approvals,
    )
except ImportError:
    from release_approval_parser import (  # type: ignore[no-redef]
        APPROVAL_BLOCK_RE,
        KV_RE,
        PR_NUM_RE,
        ApprovalGateDecision,
        OwnerApproval,
        _ALLOWED_APPROVAL_KEYS,
        _FENCE_LINE_RE,
        _HTML_CODE_CLOSE_RE,
        _HTML_COMMENT_CLOSED_RE,
        _HTML_COMMENT_UNCLOSED_RE,
        _HTML_PRE_CLOSE_RE,
        _HTML_PRE_CODE_CLOSED_RE,
        _HTML_PRE_CODE_OPEN_RE,
        _HTML_PRE_CODE_UNCLOSED_RE,
        _OWNER_BODY_CONFLICT_RE,
        _TRAILING_FENCED_APPROVAL_RE,
        _parse_single_approval_block,
        _strip_inline_code_spans,
        _strip_non_authoritative_text,
        parse_owner_approval,
        strip_non_authoritative_markdown,
        verify_all_owner_approvals,
    )

_DISPATCH_SESSION_RE = re.compile(
    r"verified_conversation_id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    re.IGNORECASE,
)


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


def _read_repo_file(repo_root: Path, rel_path: str, *, trusted_ref: str | None = None) -> str:
    """Read a repository file from a trusted Git ref (preferred) or confined working tree."""
    if trusted_ref is not None:
        ref = trusted_ref.strip()
        if not ref or ref.startswith("-"):
            raise ValueError(f"Invalid trusted Git ref: {trusted_ref!r}")
        clean_rel = _validate_repo_relative_path(rel_path)
        proc = subprocess.run(
            ["git", "show", f"{ref}:{clean_rel.as_posix()}"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout
    clean_rel = _validate_repo_relative_path(rel_path, repo_root=repo_root)
    target = repo_root / clean_rel
    if not target.is_file():
        raise FileNotFoundError(f"Missing baseline owner prompt: {target}")
    return target.read_text(encoding="utf-8")


def load_release_owners(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "owners" not in data or "chief_owner" not in data:
        raise ValueError(f"Invalid release owners config: {config_path}")
    return data


def load_release_owners_from_git(
    repo_root: Path,
    ref: str,
    rel_path: str = "scripts/ci/config/release-owners.json",
) -> dict[str, Any]:
    """Load release-owners.json strictly from a trusted Git ref (e.g. main_sha)."""
    raw = _read_repo_file(repo_root, rel_path, trusted_ref=ref)
    data = json.loads(raw)
    if not isinstance(data, dict) or "owners" not in data or "chief_owner" not in data:
        raise ValueError(f"Invalid release owners config at {ref}:{rel_path}")
    return data


def resolve_impacted_owners(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> tuple[list[str], str]:
    """Deterministically resolve impacted module owners (B-I) and chief owner (A)."""
    matched_by_owner, chief = map_changed_paths_to_owners(changed_paths, config)
    return sorted(matched_by_owner), chief


def _format_files_preview(effective_files: Sequence[str], scope_result: Any) -> str:
    files_preview = "\n".join(f"- `{sanitize_path_for_prompt(f)}`" for f in effective_files[:80])
    if len(effective_files) > 80:
        files_preview += f"\n- ... ({len(effective_files) - 80} more files)"
    if scope_result is not None and scope_result.cross_module_overview:
        files_preview = f"{scope_result.cross_module_overview}\n{files_preview}"
    return files_preview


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
) -> str:
    """Build a self-contained cold-start ChatGPT prompt prepending Global Contract v2 and the owner baseline prompt.

    Note: Production Stage 1 invocations omit `prior_module_approvals` by default so that
    `expected_prompt_sha256` remains order-independent across Stage 1 owners and Anti-Bias
    independent review isolation is preserved.
    """
    if partial_batch and not (source_release_branch and source_release_branch.strip()):
        raise ValueError("source_release_branch is required when partial_batch=True")
    spec = config["owners"][owner_id]
    explicit_global_path = config.get("global_contract_path")
    if explicit_global_path is not None:
        global_contract = _read_repo_file(
            repo_root, str(explicit_global_path), trusted_ref=trusted_ref
        ).strip()
    else:
        try:
            global_contract = _read_repo_file(
                repo_root, DEFAULT_GLOBAL_CONTRACT_PATH, trusted_ref=trusted_ref
            ).strip()
        except (FileNotFoundError, subprocess.CalledProcessError):
            global_contract = _GLOBAL_CONTRACT_V2_FALLBACK
    baseline_prompt = _read_repo_file(repo_root, spec["prompt_path"], trusted_ref=trusted_ref).strip()

    role = spec["role"]
    is_chief = bool(spec.get("is_chief_owner"))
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
    files_preview = _format_files_preview(effective_files, scope_result)

    baseline_only_block = ""
    if baseline_only and not partial_batch:
        baseline_only_block = (
            "## Baseline-Only Review Mode (0 New Candidate PRs)\n"
            "- All newly queued candidate PRs have been ejected; `release_sha` equals the already-integrated baseline only.\n"
            "- Apply the same Owner review standards without lowering defect or risk thresholds.\n"
            "- If the already-integrated baseline has no real defect or material unverified risk, output `verdict: APPROVE` with `rejected_prs: none`.\n"
            "- If an already-integrated baseline PR has a real defect, output `verdict: REJECT` and cite the exact offending positive PR number(s) from `Included PRs` in `rejected_prs` (which intentionally hard-stops promotion without rewriting the integration branch).\n"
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
            "- If any included PR in this batch has a real defect or material unverified risk, output `verdict: REJECT` and cite the exact offending positive PR number(s) from `Included PRs` in `rejected_prs` (preserving hard-stop); NEVER output `verdict: REJECT` with `rejected_prs: none` or `[]`.\n\n"
        )

    prompt_text = (
        f"{global_contract}\n\n"
        f"---\n"
        f"{baseline_prompt}\n\n"
        f"---\n"
        f"# {stage_label}\n"
        f"- Role: Owner {owner_id} — {role}\n"
        f"- Candidate Branch: `{release_branch}`\n"
        f"- Candidate HEAD SHA (must match verbatim): `{release_sha}`\n"
        f"- Included PRs: {pr_list}\n\n"
        f"{_build_release_train_context_line(release_branch=release_branch, pr_numbers=pr_numbers, integrated_pr_numbers=integrated_pr_numbers, baseline_only=baseline_only, partial_batch=partial_batch, source_release_branch=source_release_branch)}"
        f"{roster_block}"
        f"{prior_block}"
        f"## Changed Files (`main..{release_branch}`)\n"
        f"{files_preview}\n\n"
        f"## Diff Summary\n"
        f"{effective_diff[:6000]}\n\n"
        f"## Anti-Bias & Independent Verification\n"
        f"- Default stance: skeptical and adversarial; independently review the candidate, NOT a rubber-stamp exercise.\n"
        f"- Do NOT anchor on green CI checks, prior Stage 1 approvals, or another owner's conclusions; independently validate every material claim.\n"
        f"- Independently verify cross-PR semantic conflicts, architecture and security invariants, edge cases, reversibility/rollback safety, and test blind spots.\n"
        f"- Verify that each PR understands and preserves original code design intent, boundary contracts, and defensive guards (or explicitly justifies intentional contract evolution); reject symptom-only patches that silently weaken invariants.\n"
        f"- Cite exact repository file paths, symbols, or named invariants in `summary` so the rationale is concrete and auditable.\n"
        f"- Reject and populate exact offending PR numbers in `rejected_prs` if ANY real defect or material unverified risk exists; do not approve on absence of a reproduced failure.\n\n"
        f"## Baseline Noise & Legacy Process Scope (Non-Blocking)\n"
        f"- Focus your `REJECT` gate strictly on real technical, architectural, security, or regression defects introduced by the candidate PRs.\n"
        f"- Pre-existing `main`-baseline failures on non-required workflows (such as `Repository hygiene` legacy `AID-2027-018` `prompt_file_bytes` or `Work Item manifest schema` with `regressions: 0`) are NOT regressions introduced by the candidate and MUST NOT be used as grounds for `REJECT` when the 6 required CI checks pass.\n"
        f"- Do NOT `REJECT` already-integrated PRs solely for minor historical reviewer formatting variations (e.g. `VERDICT: APPROVE` vs `Final Verdict: APPROVE`) when `so-mcp` records show genuine independent approval.\n"
        f"- Do NOT `REJECT` in Stage 1 solely for missing a separate pre-train cross-owner sign-off memo when both impacted Owners are independently reviewing this exact candidate in Stage 1/Stage 2 and no technical conflict exists.\n"
        f"- Pre-Gate Machine Evidence Verification: `verify_review_evidence` has ALREADY machine-verified all included PRs' review evidence, exact HEAD SHA bindings, and worker/reviewer independence before entering this Owner Gate.\n"
        f"- Non-ChatGPT Worker Sessions: `worker_session` identifiers matching `NON_CHATGPT_WORKER_RE` (`gemini-*` / `opencode-*`, pattern `^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{{2,63}}$`) are authorized, policy-compliant worker identifiers (not ChatGPT `so-mcp` UUIDs); do NOT `REJECT` because a PR's `worker_session` uses a compliant `gemini-*` or `opencode-*` identifier.\n\n"
        f"## Trusted Session ID Handling\n"
        f"If your own `so-mcp` session UUID is not directly visible in-context, write `session_id: NOT_AVAILABLE`. Never fabricate a session UUID; the trusted dispatcher binds your verified `session_id` automatically.\n\n"
        f"{baseline_only_block}"
        f"{partial_batch_block}"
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
    if scope_result is not None:
        log_domain_prompt_scope(scope_result, prompt_text)
    return prompt_text


def _handle_dispatch_error(
    exc: subprocess.CalledProcessError,
    attempt: int,
    retries: int,
    retry_delay_seconds: float,
    sleep_fn: Callable[[float], None],
) -> None:
    stderr = str(exc.stderr or "")
    detail = "\n".join(part.strip() for part in (exc.stderr, exc.stdout) if part and part.strip())[:800]
    if not _is_transient_outcome_unknown(stderr):
        raise RuntimeError(f"Dispatcher exited with status {exc.returncode}: {detail}") from exc
    if attempt > retries:
        raise RuntimeError(f"Dispatcher OUTCOME_UNKNOWN after {attempt} attempts: {detail}") from exc
    if retry_delay_seconds > 0:
        sleep_fn(retry_delay_seconds * attempt)


def dispatch_chatgpt_owner_eval_with_session(
    eval_cmd: Sequence[str],
    prompt: str,
    *,
    timeout_seconds: int | None = None,
    require_session_id: bool = True,
    max_outcome_unknown_retries: int | None = None,
    retry_delay_seconds: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, str]:
    """Invoke stateless ChatGPT/so-mcp eval command and require verified_conversation_id on stderr (Fail-Closed)."""
    resolved_timeout = _resolve_owner_eval_timeout(timeout_seconds)
    retries = _resolve_outcome_unknown_retries(max_outcome_unknown_retries)
    attempt = 0
    while True:
        attempt += 1
        try:
            proc = subprocess.run(
                list(eval_cmd), input=prompt, capture_output=True, text=True,
                timeout=resolved_timeout, check=True,
            )
            break
        except subprocess.CalledProcessError as exc:
            _handle_dispatch_error(exc, attempt, retries, retry_delay_seconds, sleep_fn)

    m = _DISPATCH_SESSION_RE.search(proc.stderr or "")
    sid = m.group(1) if m else ""
    if require_session_id and not sid:
        raise RuntimeError("Dispatcher did not emit verified_conversation_id on stderr (Fail-Closed)")
    return proc.stdout, sid


def _resolve_outcome_unknown_retries(explicit_retries: int | None) -> int:
    """Resolve the bounded transient dispatcher retry count (0..5)."""
    if explicit_retries is not None:
        if (
            isinstance(explicit_retries, bool)
            or not isinstance(explicit_retries, int)
            or not 0 <= explicit_retries <= 5
        ):
            raise ValueError("OUTCOME_UNKNOWN retries must be an integer in 0..5")
        return explicit_retries

    raw = os.environ.get("AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES")
    if raw is None:
        return 2
    try:
        retries = int(raw.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError(
            "AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES must be an integer in 0..5"
        ) from exc
    if not 0 <= retries <= 5:
        raise ValueError(
            "AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES must be an integer in 0..5"
        )
    return retries


def _is_transient_outcome_unknown(stderr: str) -> bool:
    text = stderr or ""
    lowered = text.lower()
    fatal_markers = (
        "authentication",
        "unauthorized",
        "forbidden",
        "permission denied",
        "permissionerror",
        "operation not permitted",
        "invalid_token",
        "http 401",
        "http 403",
        "syntaxerror",
        "syntax error",
        "invalid syntax",
        "importerror",
        "filenotfounderror",
        "valueerror",
    )
    if any(marker in lowered for marker in fatal_markers):
        return False
    return re.search(r"\boutcome_unknown\b", text, re.IGNORECASE) is not None


def dispatch_chatgpt_owner_eval(
    eval_cmd: Sequence[str],
    prompt: str,
    *,
    timeout_seconds: int | None = None,
) -> str:
    """Invoke an external stateless ChatGPT/so-mcp evaluation command via stdin/stdout."""
    out, _ = dispatch_chatgpt_owner_eval_with_session(
        eval_cmd, prompt, timeout_seconds=timeout_seconds, require_session_id=False
    )
    return out


def _resolve_owner_eval_timeout(explicit_timeout: int | None) -> int:
    """Resolve the owner evaluator deadline, failing loudly on unsafe configuration."""
    if explicit_timeout is not None:
        if isinstance(explicit_timeout, bool) or not isinstance(explicit_timeout, int) or explicit_timeout < 60:
            raise ValueError("Owner evaluation timeout must be an integer of at least 60 seconds")
        return explicit_timeout

    raw_timeout = os.environ.get("AIMBA_OWNER_EVAL_TIMEOUT_SECONDS")
    if raw_timeout is None:
        return 2400
    try:
        timeout = int(raw_timeout.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError(
            "AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds"
        ) from exc
    if timeout < 60:
        raise ValueError(
            "AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds"
        )
    return timeout


DEFAULT_OWNER_RETRY_ATTEMPTS = 3

_OWNER_NON_TRANSIENT_ERROR_RE = re.compile(
    r"(?:verified_conversation_id"
    r"|\b(?:authentication|unauthorized|forbidden|permission\s+denied|permissionerror"
    r"|operation\s+not\s+permitted|invalid_token|http\s*(?:400|401|403|404|422)"
    r"|401\s+unauthorized|403\s+forbidden|422\s+unprocessable"
    r"|x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority"
    r"|syntaxerror|syntax\s+error|invalid\s+syntax|importerror|modulenotfounderror"
    r"|filenotfounderror|valueerror|typeerror|keyerror|attributeerror|nameerror|assertionerror)\b)",
    re.IGNORECASE,
)
_OWNER_TRANSIENT_ERROR_RE = re.compile(
    r"(?:\b(?:http\s*5\d{2}|50[0234]\s+(?:internal\s+server\s+error|bad\s+gateway|service\s+unavailable|gateway\s+timeout)"
    r"|http\s*429|429\s+too\s+many\s+requests|status(?:_code)?\s*[:=]?\s*429|too\s+many\s+requests|rate[ -]?limit(?:ed|ing|\s+exceeded)?"
    r"|timed?\s*out|timeout|deadline\s+exceeded|outcome_unknown"
    r"|connection\s+(?:reset|refused|aborted|closed)|broken\s+pipe|network\s+(?:is\s+)?unreachable"
    r"|could\s+not\s+resolve\s+host|temporary\s+failure\s+in\s+name\s+resolution|remote\s+end\s+hung\s+up"
    r"|gnutls|tls\s+(?:handshake|connection)|remote\s+error:\s*tls:|bad\s+record\s+mac|goaway|stream\s+error)\b"
    r"|(?:^|[\s:\"'`])(?:unexpected\s+)?eof(?:\s|$|[\"',.]))",
    re.IGNORECASE,
)


def _is_retryable_owner_eval_error(exc: BaseException) -> bool:
    """Return True only for explicit transient network/timeout/rate-limit/5xx/EOF errors."""
    if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        return True
    if not isinstance(exc, RuntimeError):
        return False
    msg = str(exc)
    return not _OWNER_NON_TRANSIENT_ERROR_RE.search(msg) and _OWNER_TRANSIENT_ERROR_RE.search(msg) is not None


def _call_owner_eval_single_attempt(eval_argv: Sequence[str], prompt: str) -> tuple[str, str]:
    """Invoke dispatch_chatgpt_owner_eval_with_session with inner OUTCOME_UNKNOWN retries disabled."""
    fn = dispatch_chatgpt_owner_eval_with_session
    target = getattr(fn, "side_effect", None)
    sig_target = target if callable(target) else fn
    try:
        params = inspect.signature(sig_target).parameters
        accepts_kw = "max_outcome_unknown_retries" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
    except (TypeError, ValueError):
        accepts_kw = True
    if accepts_kw:
        return fn(eval_argv, prompt, require_session_id=True, max_outcome_unknown_retries=0)
    return fn(eval_argv, prompt, require_session_id=True)


def dispatch_owner_eval_with_retry(
    eval_argv: Sequence[str],
    prompt: str,
    *,
    max_attempts: int = DEFAULT_OWNER_RETRY_ATTEMPTS,
    fallback_eval_cmd: str | None = None,
    retry_delay_seconds: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, str]:
    """Invoke primary owner dispatcher with bounded in-step retries and optional fallback."""
    attempts = max(1, max_attempts)
    last_exc: BaseException | None = None
    for attempt in range(1, attempts + 1):
        try:
            return _call_owner_eval_single_attempt(eval_argv, prompt)
        except (RuntimeError, subprocess.TimeoutExpired, TimeoutError) as exc:
            if not _is_retryable_owner_eval_error(exc):
                raise
            last_exc = exc
            if attempt < attempts and retry_delay_seconds > 0:
                sleep_fn(retry_delay_seconds * attempt)
    fb_raw = (
        fallback_eval_cmd
        if fallback_eval_cmd is not None
        else os.environ.get("AIMBA_OWNER_FALLBACK_DISPATCHER_CMD", "")
    ).strip()
    if fb_raw:
        return _call_owner_eval_single_attempt(shlex.split(fb_raw), prompt)
    assert last_exc is not None
    raise last_exc
