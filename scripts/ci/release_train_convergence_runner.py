"""Automated post-commit convergence runner (Issue #324 Part 2).

Unifies automated retroactive attestation and automated revert (with optional
Gemini conflict resolution) behind a single Fail-Closed state machine. All
generated convergence PRs target the active `release/*` branch and MUST pass
standard `pr-gate` CI + independent V2 review + Owner gate before merging.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from scripts.ci.release_train_convergence import (
    BlockingAncestor,
    ConvergenceDecision,
    DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
    build_convergence_attestation_block,
    check_convergence_guardrails,
)

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)
_DEFAULT_STATE_FILENAME = "convergence_attempts_state.json"


@dataclass(frozen=True)
class ConvergenceExecutionResult:
    status: str  # "pr_created" | "escalated" | "skipped_guardrail" | "failed"
    action: str
    target_sha: str
    target_pr: Optional[int]
    pr_url: str = ""
    branch_name: str = ""
    reason: str = ""
    conflict_resolved_by_ai: bool = False


def parse_ai_convergence_decision(
    raw_text: str,
    *,
    target_sha: str,
    target_pr: Optional[int],
) -> ConvergenceDecision:
    """Fail-Closed parser for AI 3-way convergence JSON (`attest` | `revert` | `escalate`)."""
    clean_sha = str(target_sha or "").strip().lower()
    text = str(raw_text or "").strip()
    m = _JSON_BLOCK_RE.search(text)
    candidate = m.group(1) if m else text
    try:
        data = json.loads(candidate)
    except (ValueError, TypeError):
        return ConvergenceDecision(
            action="escalate",
            target_sha=clean_sha,
            target_pr=target_pr,
            reason="ai_decision_parse_failed: non-JSON output (Fail-Closed)",
        )
    if not isinstance(data, Mapping):
        return ConvergenceDecision(
            action="escalate",
            target_sha=clean_sha,
            target_pr=target_pr,
            reason="ai_decision_parse_failed: expected JSON object (Fail-Closed)",
        )
    action = str(data.get("action") or "").strip().lower()
    reason = " ".join(str(data.get("reason") or "").split()).strip()
    if action not in ("attest", "revert", "escalate") or not reason:
        return ConvergenceDecision(
            action="escalate",
            target_sha=clean_sha,
            target_pr=target_pr,
            reason=f"ai_decision_invalid: action={action!r} reason_present={bool(reason)} (Fail-Closed)",
        )
    attested = (clean_sha,) if action in ("attest", "revert") else ()
    return ConvergenceDecision(
        action=action,
        target_sha=clean_sha,
        target_pr=target_pr,
        reason=reason,
        attested_commits=attested,
    )


def _load_attempt_state(state_path: Optional[Path]) -> Dict[str, Any]:
    if state_path is None or not state_path.exists():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_attempt_state_atomic(state_path: Optional[Path], data: Mapping[str, Any]) -> None:
    if state_path is None:
        return
    state_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".conv_state_", suffix=".tmp", dir=str(state_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dict(data), fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, state_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _record_attempt(
    state_path: Optional[Path],
    target_sha: str,
    *,
    status: str,
    pr_url: str = "",
) -> int:
    data = _load_attempt_state(state_path)
    prev = data.get(target_sha) if isinstance(data.get(target_sha), dict) else {}
    count = int(prev.get("attempts") or 0) + 1
    data[target_sha] = {"attempts": count, "last_status": status, "pr_url": pr_url}
    _save_attempt_state_atomic(state_path, data)
    return count


def _default_run_git(repo_dir: str, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )


def _read_unmerged_files(
    repo_dir: str,
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]],
) -> List[str]:
    proc = git_fn(repo_dir, ["diff", "--name-only", "--diff-filter=U"])
    if proc.returncode != 0:
        return []
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


def _prepare_revert_commit(
    decision: ConvergenceDecision,
    *,
    repo_dir: str,
    target_subject: str,
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]],
    conflict_resolver_fn: Optional[Callable[[str, str, Sequence[str]], Tuple[str, str]]],
) -> Tuple[bool, bool, str]:
    """Run `git revert --no-commit` and invoke optional Gemini conflict resolver on conflict.

    Returns (ok, conflict_resolved_by_ai, detail).
    """
    rev = git_fn(repo_dir, ["revert", "--no-commit", decision.target_sha])
    if rev.returncode == 0:
        return True, False, "clean_revert"
    conflicts = _read_unmerged_files(repo_dir, git_fn)
    if not conflicts or conflict_resolver_fn is None:
        git_fn(repo_dir, ["revert", "--abort"])
        return False, False, f"revert_conflict_without_resolver: {conflicts[:5]}"
    status, detail = conflict_resolver_fn(repo_dir, decision.target_sha, conflicts)
    if status != "resolved":
        git_fn(repo_dir, ["revert", "--abort"])
        return False, False, f"conflict_resolver_declined:{status}:{detail}"
    remaining = _read_unmerged_files(repo_dir, git_fn)
    if remaining:
        git_fn(repo_dir, ["revert", "--abort"])
        return False, False, f"conflict_resolver_left_unmerged_files:{remaining[:5]}"
    return True, True, detail or "resolved_by_ai"


def _build_convergence_pr_texts(
    decision: ConvergenceDecision,
    *,
    target_subject: str,
) -> Tuple[str, str, str]:
    att_block = build_convergence_attestation_block(
        decision.attested_commits,
        reason=f"{decision.action}: {decision.reason}",
    )
    pr_tag = f"#{decision.target_pr}" if decision.target_pr else decision.target_sha[:12]
    if decision.action == "revert":
        clean_subj = target_subject or decision.target_sha[:12]
        title = f"revert(convergence): revert {pr_tag} ({decision.target_sha[:12]})"
        commit_msg = f"{title}\n\nReverts {decision.target_sha} ({clean_subj}).\nReason: {decision.reason}\n\n{att_block}\n"
    else:
        title = f"chore(convergence): retroactively attest {pr_tag} ({decision.target_sha[:12]})"
        commit_msg = f"{title}\n\nRetroactive convergence attestation for {decision.target_sha}.\nReason: {decision.reason}\n\n{att_block}\n"
    pr_body = (
        f"Automated convergence PR ({decision.action}) for `{decision.target_sha[:12]}` ({pr_tag}).\n\n"
        f"- Action: `{decision.action}`\n"
        f"- Reason: {decision.reason}\n\n"
        f"{att_block}\n"
    )
    return title, commit_msg, pr_body


def execute_convergence_action(
    decision: ConvergenceDecision,
    *,
    repo: str,
    release_branch: str,
    repo_dir: str,
    target_subject: str = "",
    base_ref: str = "",
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]] = _default_run_git,
    open_pr_fn: Optional[Callable[[str, str, str, str, str], str]] = None,
    escalate_fn: Optional[Callable[[Optional[int], str, str], None]] = None,
    conflict_resolver_fn: Optional[Callable[[str, str, Sequence[str]], Tuple[str, str]]] = None,
    has_inflight_pr: bool = False,
    state_path: Optional[Path] = None,
    max_attempts: int = DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
) -> ConvergenceExecutionResult:
    """Execute one Fail-Closed convergence action (`attest` | `revert` | `escalate`)."""
    prior_attempts = int((_load_attempt_state(state_path).get(decision.target_sha) or {}).get("attempts") or 0)
    ok_guard, guard_reason = check_convergence_guardrails(
        decision,
        target_subject=target_subject,
        prior_attempts=prior_attempts,
        max_attempts=max_attempts,
        has_inflight_pr=has_inflight_pr,
    )
    if not ok_guard:
        return ConvergenceExecutionResult(
            status="skipped_guardrail",
            action=decision.action,
            target_sha=decision.target_sha,
            target_pr=decision.target_pr,
            reason=guard_reason,
        )
    if decision.action == "escalate":
        if escalate_fn is not None:
            escalate_fn(decision.target_pr, decision.target_sha, decision.reason)
        _record_attempt(state_path, decision.target_sha, status="escalated")
        return ConvergenceExecutionResult(
            status="escalated",
            action="escalate",
            target_sha=decision.target_sha,
            target_pr=decision.target_pr,
            reason=decision.reason,
        )

    branch_name = f"chore/converge-{decision.action}-{decision.target_sha[:10]}"
    eff_base = base_ref or f"origin/{release_branch}"
    co = git_fn(repo_dir, ["checkout", "-B", branch_name, eff_base])
    if co.returncode != 0:
        _record_attempt(state_path, decision.target_sha, status="failed")
        return ConvergenceExecutionResult(
            status="failed",
            action=decision.action,
            target_sha=decision.target_sha,
            target_pr=decision.target_pr,
            branch_name=branch_name,
            reason=f"checkout_failed: {co.stderr.strip()}",
        )

    conflict_resolved = False
    if decision.action == "revert":
        rev_ok, conflict_resolved, rev_detail = _prepare_revert_commit(
            decision,
            repo_dir=repo_dir,
            target_subject=target_subject,
            git_fn=git_fn,
            conflict_resolver_fn=conflict_resolver_fn,
        )
        if not rev_ok:
            if escalate_fn is not None:
                escalate_fn(decision.target_pr, decision.target_sha, rev_detail)
            _record_attempt(state_path, decision.target_sha, status="escalated")
            return ConvergenceExecutionResult(
                status="escalated",
                action="revert",
                target_sha=decision.target_sha,
                target_pr=decision.target_pr,
                branch_name=branch_name,
                reason=rev_detail,
            )

    title, commit_msg, pr_body = _build_convergence_pr_texts(decision, target_subject=target_subject)
    commit_args = ["commit", "--allow-empty", "-m", commit_msg] if decision.action == "attest" else ["commit", "-m", commit_msg]
    cm = git_fn(repo_dir, commit_args)
    if cm.returncode != 0:
        _record_attempt(state_path, decision.target_sha, status="failed")
        return ConvergenceExecutionResult(
            status="failed",
            action=decision.action,
            target_sha=decision.target_sha,
            target_pr=decision.target_pr,
            branch_name=branch_name,
            reason=f"commit_failed: {cm.stderr.strip()}",
        )

    pr_url = open_pr_fn(repo, release_branch, branch_name, title, pr_body) if open_pr_fn is not None else ""
    _record_attempt(state_path, decision.target_sha, status="pr_created", pr_url=pr_url)
    return ConvergenceExecutionResult(
        status="pr_created",
        action=decision.action,
        target_sha=decision.target_sha,
        target_pr=decision.target_pr,
        pr_url=pr_url,
        branch_name=branch_name,
        reason=decision.reason,
        conflict_resolved_by_ai=conflict_resolved,
    )
