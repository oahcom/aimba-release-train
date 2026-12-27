"""Automated post-commit convergence runner (Issue #324 Part 2).

Unifies automated retroactive attestation and automated revert (with optional
Gemini conflict resolution) behind a single Fail-Closed state machine. All
generated convergence PRs target the active `release/*` branch and MUST pass
standard `pr-gate` CI + independent V2 review + Owner gate before merging.
"""
from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_convergence_runner", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_convergence_runner", sys.modules[__name__])

try:
    from scripts.ci._release_train_convergence_git import (
        _JSON_BLOCK_RE, WorktreeCleanupError, _build_convergence_pr_texts, _default_run_git, _isolated_worktree,
        _prepare_revert_commit, _read_unmerged_files, build_convergence_prompt,
        call_convergence_ai_cmd, default_gemini_conflict_resolver, parse_ai_convergence_decision,
    )
    from scripts.ci._release_train_convergence_state import (
        _DEFAULT_STATE_FILENAME, ConvergenceStateError, _load_attempt_state, _locked_attempt_state,
        _norm_sha_key, _record_attempt, _save_attempt_state_atomic, default_escalate_convergence,
        default_has_inflight_pr, default_open_convergence_pr,
    )
    from scripts.ci.release_train_convergence import (
        BlockingAncestor, ConvergenceDecision, DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
        HARD_NON_CONVERGEABLE_LABELS, build_convergence_attestation_block, check_convergence_guardrails,
    )
    from scripts.ci.release_train_common import validate_git_branch_name
    from scripts.ci.release_train_convergence_evidence import (
        collect_convergence_context, default_ancestor_context, default_downstream_context,
    )
except ImportError:  # pragma: no cover
    from release_train_common import validate_git_branch_name  # type: ignore[no-redef]
    from _release_train_convergence_git import (  # type: ignore[no-redef]
        _JSON_BLOCK_RE, WorktreeCleanupError, _build_convergence_pr_texts, _default_run_git, _isolated_worktree,
        _prepare_revert_commit, _read_unmerged_files, build_convergence_prompt,
        call_convergence_ai_cmd, default_gemini_conflict_resolver, parse_ai_convergence_decision,
    )
    from _release_train_convergence_state import (  # type: ignore[no-redef]
        _DEFAULT_STATE_FILENAME, ConvergenceStateError, _load_attempt_state, _locked_attempt_state,
        _norm_sha_key, _record_attempt, _save_attempt_state_atomic, default_escalate_convergence,
        default_has_inflight_pr, default_open_convergence_pr,
    )
    from release_train_convergence import (  # type: ignore[no-redef]
        BlockingAncestor, ConvergenceDecision, DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
        HARD_NON_CONVERGEABLE_LABELS, build_convergence_attestation_block, check_convergence_guardrails,
    )
    from release_train_convergence_evidence import (  # type: ignore[no-redef]
        collect_convergence_context, default_ancestor_context, default_downstream_context,
    )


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


def _make_result(
    decision: ConvergenceDecision,
    *,
    status: str,
    action: Optional[str] = None,
    pr_url: str = "",
    branch_name: str = "",
    reason: str = "",
    conflict_resolved_by_ai: bool = False,
) -> ConvergenceExecutionResult:
    return ConvergenceExecutionResult(
        status=status, action=action or decision.action, target_sha=decision.target_sha,
        target_pr=decision.target_pr, pr_url=pr_url, branch_name=branch_name,
        reason=reason, conflict_resolved_by_ai=conflict_resolved_by_ai,
    )


def _run_escalation(
    decision: ConvergenceDecision,
    *,
    escalate_fn: Optional[Callable[[Optional[int], str, str], None]],
    state_path: Optional[Path],
    reason: str,
    action: Optional[str] = None,
    branch_name: str = "",
    error_prefix: str = "",
) -> ConvergenceExecutionResult:
    eff_action = action or decision.action
    try:
        if escalate_fn is not None:
            escalate_fn(decision.target_pr, decision.target_sha, reason)
    except Exception as exc:
        _record_attempt(state_path, decision.target_sha, status="failed")
        err_reason = f"{error_prefix}; escalation_failed: {exc}" if error_prefix else f"escalation_failed: {exc}"
        return _make_result(decision, status="failed", action=eff_action, branch_name=branch_name, reason=err_reason)
    _record_attempt(state_path, decision.target_sha, status="escalated")
    return _make_result(decision, status="escalated", action=eff_action, branch_name=branch_name, reason=reason)


def _execute_in_worktree(
    decision: ConvergenceDecision,
    *,
    repo: str, release_branch: str, repo_dir: str, branch_name: str, eff_base: str, target_subject: str,
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]],
    open_pr_fn: Optional[Callable[[str, str, str, str, str, str], str]],
    escalate_fn: Optional[Callable[[Optional[int], str, str], None]],
    conflict_resolver_fn: Optional[Callable[[str, str, Sequence[str]], Tuple[str, str]]],
    state_path: Optional[Path], cleanup_branch: bool,
) -> ConvergenceExecutionResult:
    wt_branch = branch_name if cleanup_branch else ""
    conflict_resolved = False
    pr_url = ""
    attempt_recorded = False
    try:
        with _isolated_worktree(repo_dir, eff_base, git_fn, branch_name=wt_branch) as (wt_dir, wt_err):
            if wt_dir is None:
                _record_attempt(state_path, decision.target_sha, status="failed")
                attempt_recorded = True
                return _make_result(decision, status="failed", branch_name=branch_name, reason=wt_err)
            co = git_fn(wt_dir, ["checkout", "-B", branch_name])
            if co.returncode != 0:
                _record_attempt(state_path, decision.target_sha, status="failed")
                attempt_recorded = True
                return _make_result(decision, status="failed", branch_name=branch_name, reason=f"checkout_failed: {co.stderr.strip()}")
            if decision.action == "revert":
                rev_ok, conflict_resolved, rev_detail = _prepare_revert_commit(
                    decision, repo_dir=wt_dir, target_subject=target_subject,
                    git_fn=git_fn, conflict_resolver_fn=conflict_resolver_fn,
                )
                if not rev_ok:
                    attempt_recorded = True
                    return _run_escalation(
                        decision, escalate_fn=escalate_fn, state_path=state_path,
                        reason=rev_detail, action="revert", branch_name=branch_name, error_prefix=rev_detail,
                    )
            title, commit_msg, pr_body = _build_convergence_pr_texts(decision, target_subject=target_subject)
            commit_args = ["commit", "--allow-empty", "-m", commit_msg] if decision.action == "attest" else ["commit", "-m", commit_msg]
            cm = git_fn(wt_dir, commit_args)
            if cm.returncode != 0:
                _record_attempt(state_path, decision.target_sha, status="failed")
                attempt_recorded = True
                return _make_result(decision, status="failed", branch_name=branch_name, reason=f"commit_failed: {cm.stderr.strip()}")
            try:
                pr_url = open_pr_fn(repo, release_branch, branch_name, title, pr_body, wt_dir) if open_pr_fn is not None else ""
            except Exception as exc:
                _record_attempt(state_path, decision.target_sha, status="failed")
                attempt_recorded = True
                return _make_result(decision, status="failed", branch_name=branch_name, reason=f"open_pr_failed: {exc}")
    except WorktreeCleanupError as exc:
        if not attempt_recorded:
            _record_attempt(state_path, decision.target_sha, status="failed", pr_url=pr_url)
        return _make_result(
            decision, status="failed", pr_url=pr_url, branch_name=branch_name,
            reason=f"worktree_cleanup_failed: {exc}", conflict_resolved_by_ai=conflict_resolved,
        )
    _record_attempt(state_path, decision.target_sha, status="pr_created", pr_url=pr_url)
    return _make_result(
        decision, status="pr_created", pr_url=pr_url, branch_name=branch_name,
        reason=decision.reason, conflict_resolved_by_ai=conflict_resolved,
    )


def execute_convergence_action(
    decision: ConvergenceDecision,
    *,
    repo: str, release_branch: str, repo_dir: str, target_subject: str = "", base_ref: str = "",
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]] = _default_run_git,
    open_pr_fn: Optional[Callable[[str, str, str, str, str, str], str]] = None,
    escalate_fn: Optional[Callable[[Optional[int], str, str], None]] = None,
    conflict_resolver_fn: Optional[Callable[[str, str, Sequence[str]], Tuple[str, str]]] = None,
    has_inflight_pr: bool = False,
    inflight_pr_fn: Optional[Callable[[str, str], bool]] = None,
    state_path: Optional[Path] = None,
    max_attempts: int = DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
    diff_truncated: bool = False,
    revert_evidence_complete: Optional[bool] = None,
    cleanup_branch: bool = False,
) -> ConvergenceExecutionResult:
    """Execute one Fail-Closed convergence action (`attest` | `revert` | `escalate`)."""
    if decision.action == "revert" and (diff_truncated or revert_evidence_complete is not True):
        decision = ConvergenceDecision(
            action="escalate", target_sha=decision.target_sha,
            target_pr=decision.target_pr, reason="revert_blocked_incomplete_evidence",
        )
    with _locked_attempt_state(state_path):
        try:
            state_data = _load_attempt_state(state_path)
        except ConvergenceStateError as exc:
            return _make_result(decision, status="skipped_guardrail", reason=str(exc))
        prev_entry = state_data.get(_norm_sha_key(decision.target_sha)) or {}
        if decision.action == "escalate" and prev_entry.get("last_status") == "escalated":
            return _make_result(decision, status="skipped_guardrail", action="escalate", reason="already_escalated")
        eff_has_inflight = bool(has_inflight_pr) or (
            bool(inflight_pr_fn(repo, decision.target_sha)) if inflight_pr_fn is not None else False
        )
        ok_guard, guard_reason = check_convergence_guardrails(
            decision, target_subject=target_subject, prior_attempts=int(prev_entry.get("attempts") or 0),
            max_attempts=max_attempts, has_inflight_pr=eff_has_inflight,
        )
        if not ok_guard:
            return _make_result(decision, status="skipped_guardrail", reason=guard_reason)
        if decision.action == "escalate":
            return _run_escalation(
                decision, escalate_fn=escalate_fn, state_path=state_path, reason=decision.reason, action="escalate",
            )
        return _execute_in_worktree(
            decision, repo=repo, release_branch=release_branch, repo_dir=repo_dir,
            branch_name=f"chore/converge-{decision.action}-{_norm_sha_key(decision.target_sha)[:10]}",
            eff_base=base_ref or f"origin/{release_branch}", target_subject=target_subject,
            git_fn=git_fn, open_pr_fn=open_pr_fn, escalate_fn=escalate_fn,
            conflict_resolver_fn=conflict_resolver_fn, state_path=state_path, cleanup_branch=cleanup_branch,
        )


def _resolve_state_path(repo_dir: str, state_path: Optional[Path]) -> Path:
    if state_path is not None:
        return state_path
    proc = _default_run_git(repo_dir, ["rev-parse", "--path-format=absolute", "--git-common-dir"])
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"Fail-Closed: cannot resolve convergence state directory for {repo_dir}: {proc.stderr.strip()}")
    return Path(proc.stdout.strip()) / _DEFAULT_STATE_FILENAME


def _precheck_ancestor_guardrails(
    repo: str, ancestor: BlockingAncestor, state_path: Path, inflight_fn: Callable[[str, str], bool],
) -> Optional[ConvergenceExecutionResult]:
    ancestor_labels = {str(lb).strip().lower() for lb in ancestor.labels if str(lb).strip()}
    if ancestor_labels & HARD_NON_CONVERGEABLE_LABELS:
        return ConvergenceExecutionResult(
            status="skipped_guardrail", action="escalate", target_sha=ancestor.sha,
            target_pr=ancestor.pr_number, reason="hard_non_convergeable_label",
        )
    try:
        with _locked_attempt_state(state_path):
            pre_state = _load_attempt_state(state_path)
    except ConvergenceStateError as exc:
        return ConvergenceExecutionResult(
            status="skipped_guardrail", action="escalate", target_sha=ancestor.sha,
            target_pr=ancestor.pr_number, reason=str(exc),
        )
    prev_entry = pre_state.get(_norm_sha_key(ancestor.sha)) or {}
    pre_reason = ""
    if prev_entry.get("last_status") == "escalated":
        pre_reason = "already_escalated"
    elif int(prev_entry.get("attempts") or 0) >= DEFAULT_MAX_CONVERGENCE_ATTEMPTS:
        pre_reason = f"max_attempts_reached:{int(prev_entry.get('attempts') or 0)}/{DEFAULT_MAX_CONVERGENCE_ATTEMPTS}"
    elif inflight_fn(repo, ancestor.sha):
        pre_reason = "inflight_convergence_pr_exists"
    if not pre_reason:
        return None
    return ConvergenceExecutionResult(
        status="skipped_guardrail", action="escalate", target_sha=ancestor.sha,
        target_pr=ancestor.pr_number, reason=pre_reason,
    )


def _evaluate_ancestor_decision(
    *,
    repo: str, release_branch: str, repo_dir: str, ancestor: BlockingAncestor, ejection_reason: str,
    eval_fn: Callable[[str], str],
    downstream_fn: Callable[[str, Sequence[int]], Tuple[str, bool]],
    ancestor_fn: Callable[..., Tuple[str, bool]],
) -> Tuple[Optional[ConvergenceDecision], Optional[ConvergenceExecutionResult], bool, bool]:
    diff_proc = _default_run_git(repo_dir, ["show", "--stat", "--patch", ancestor.sha])
    diff_ok = diff_proc.returncode == 0
    full_diff = diff_proc.stdout if diff_ok else ""
    diff_truncated = len(full_diff) > 6000
    commit_diff_or_err = full_diff[:6000] if diff_ok else (diff_proc.stderr or "git show failed").strip()
    ds_text, ds_ok, anc_text, anc_ok, callback_err = collect_convergence_context(
        repo, ancestor, ejection_reason, repo_dir, downstream_fn, ancestor_fn,
    )
    evidence_complete = ds_ok and anc_ok
    if callback_err:
        return ConvergenceDecision("escalate", ancestor.sha, ancestor.pr_number, callback_err), None, diff_truncated, evidence_complete
    if not diff_ok:
        return (
            ConvergenceDecision("escalate", ancestor.sha, ancestor.pr_number, f"failed_to_read_commit_diff: {commit_diff_or_err}"),
            None, diff_truncated, evidence_complete,
        )
    prompt = build_convergence_prompt(
        ancestor, commit_diff=commit_diff_or_err, ejection_reason=ejection_reason,
        release_branch=release_branch, diff_truncated=diff_truncated,
        downstream_context=ds_text, downstream_context_complete=ds_ok,
        ancestor_context=anc_text, ancestor_context_complete=anc_ok,
    )
    try:
        raw_resp = eval_fn(prompt)
    except Exception as exc:
        return None, ConvergenceExecutionResult(
            status="failed", action="escalate", target_sha=ancestor.sha,
            target_pr=ancestor.pr_number, reason=f"ai_eval_failed: {type(exc).__name__}: {exc}",
        ), diff_truncated, evidence_complete
    if not str(raw_resp or "").strip():
        return None, ConvergenceExecutionResult(
            status="failed", action="escalate", target_sha=ancestor.sha,
            target_pr=ancestor.pr_number, reason="ai_eval_empty_response",
        ), diff_truncated, evidence_complete
    return parse_ai_convergence_decision(raw_resp, target_sha=ancestor.sha, target_pr=ancestor.pr_number), None, diff_truncated, evidence_complete


def _process_one_blocking_ancestor(
    ancestor: BlockingAncestor,
    *,
    repo: str, release_branch: str, repo_dir: str, base_ref: str, ai_cmd: Sequence[str] | str,
    eff_state_path: Path, eval_fn: Callable[[str], str],
    eff_open_pr: Callable[[str, str, str, str, str, str], str],
    eff_escalate: Callable[[Optional[int], str, str], None],
    eff_inflight: Callable[[str, str], bool],
    conflict_resolver_fn: Optional[Callable[[str, str, Sequence[str]], Tuple[str, str]]],
    reasons_map: Mapping[str, str],
    downstream_fn: Callable[[str, Sequence[int]], Tuple[str, bool]],
    ancestor_fn: Callable[..., Tuple[str, bool]],
) -> ConvergenceExecutionResult:
    skipped = _precheck_ancestor_guardrails(repo, ancestor, eff_state_path, eff_inflight)
    if skipped is not None:
        return skipped
    decision, early_err, diff_truncated, evidence_complete = _evaluate_ancestor_decision(
        repo=repo, release_branch=release_branch, repo_dir=repo_dir, ancestor=ancestor,
        ejection_reason=str(reasons_map.get(ancestor.sha) or ""),
        eval_fn=eval_fn, downstream_fn=downstream_fn, ancestor_fn=ancestor_fn,
    )
    if early_err is not None or decision is None:
        return early_err or ConvergenceExecutionResult(
            status="failed", action="escalate", target_sha=ancestor.sha,
            target_pr=ancestor.pr_number, reason="ai_eval_empty_response",
        )
    effective_resolver = conflict_resolver_fn
    if effective_resolver is None and ai_cmd:
        effective_resolver = lambda rdir, sha, paths: default_gemini_conflict_resolver(
            rdir, sha, paths, repo=repo, release_branch=release_branch, ai_cmd=ai_cmd,
        )
    effective_escalate = eff_escalate
    if ancestor.pr_number is None:
        if ancestor.downstream_prs:
            downstream_target_pr = ancestor.downstream_prs[0]
            effective_escalate = lambda _pr, sha, rsn: eff_escalate(
                downstream_target_pr, sha, f"bare_commit_escalated: {rsn}",
            )
        else:
            effective_escalate = lambda _pr, _sha, _rsn: None
    res = execute_convergence_action(
        decision, repo=repo, release_branch=release_branch, repo_dir=repo_dir,
        target_subject=ancestor.subject, base_ref=base_ref, open_pr_fn=eff_open_pr,
        escalate_fn=effective_escalate, conflict_resolver_fn=effective_resolver,
        has_inflight_pr=False, inflight_pr_fn=eff_inflight, diff_truncated=diff_truncated,
        revert_evidence_complete=evidence_complete, state_path=eff_state_path, cleanup_branch=True,
    )
    if ancestor.pr_number is None and res.status == "escalated":
        return _make_result(
            decision, status="escalated", action=res.action, pr_url=res.pr_url,
            branch_name=res.branch_name, reason=f"bare_commit_escalated: {res.reason}",
            conflict_resolved_by_ai=res.conflict_resolved_by_ai,
        )
    return res


def run_transient_convergence_hook(
    *,
    repo: str, release_branch: str, repo_dir: str, blocking_ancestors: Sequence[BlockingAncestor],
    ai_cmd: Sequence[str] | str = "", base_ref: str = "", state_path: Optional[Path] = None,
    max_per_cycle: int = 1,
    ai_eval_fn: Optional[Callable[[str], str]] = None,
    open_pr_fn: Optional[Callable[[str, str, str, str, str, str], str]] = None,
    escalate_fn: Optional[Callable[[Optional[int], str, str], None]] = None,
    conflict_resolver_fn: Optional[Callable[[str, str, Sequence[str]], Tuple[str, str]]] = None,
    inflight_pr_fn: Optional[Callable[[str, str], bool]] = None,
    ejection_reasons_by_sha: Optional[Mapping[str, str]] = None,
    downstream_context_fn: Optional[Callable[[str, Sequence[int]], Tuple[str, bool]]] = None,
    ancestor_context_fn: Optional[Callable[..., Tuple[str, bool]]] = None,
    default_branch: str = "main",
) -> List[ConvergenceExecutionResult]:
    """Evaluate and execute up to `max_per_cycle` blocking ancestors on `transient_replay_blocked`."""
    branch = validate_git_branch_name(default_branch)
    eval_fn = ai_eval_fn or ((lambda p: call_convergence_ai_cmd(p, ai_cmd=ai_cmd)) if ai_cmd else None)
    if eval_fn is None or not blocking_ancestors:
        return []
    eff_state_path = _resolve_state_path(repo_dir, state_path)
    reasons_map = ejection_reasons_by_sha or {}
    if any(str(k).startswith(("scan_incomplete:", "__")) for k in reasons_map):
        first = blocking_ancestors[0]
        return [ConvergenceExecutionResult(
            status="skipped_guardrail", action="escalate", target_sha=first.sha,
            target_pr=first.pr_number, reason="ancestor_scan_incomplete",
        )]
    eff_open_pr = open_pr_fn or (lambda r, rb, br, t, b, wt: default_open_convergence_pr(r, rb, br, t, b, wt))
    eff_escalate = escalate_fn or (lambda pr_num, sha, rsn: default_escalate_convergence(repo, pr_num, sha, rsn))
    eff_inflight = inflight_pr_fn or default_has_inflight_pr
    downstream_fn = downstream_context_fn or default_downstream_context
    raw_anc_fn = ancestor_context_fn or default_ancestor_context
    ancestor_fn = (
        (lambda *a, **kw: raw_anc_fn(*a, default_branch=branch, **kw))
        if (branch != "main" and raw_anc_fn is default_ancestor_context)
        else raw_anc_fn
    )
    budget = max(1, int(max_per_cycle))
    results: List[ConvergenceExecutionResult] = []
    executed = 0
    for ancestor in blocking_ancestors:
        if executed >= budget:
            break
        res = _process_one_blocking_ancestor(
            ancestor, repo=repo, release_branch=release_branch, repo_dir=repo_dir, base_ref=base_ref,
            ai_cmd=ai_cmd, eff_state_path=eff_state_path, eval_fn=eval_fn,
            eff_open_pr=eff_open_pr, eff_escalate=eff_escalate, eff_inflight=eff_inflight,
            conflict_resolver_fn=conflict_resolver_fn, reasons_map=reasons_map,
            downstream_fn=downstream_fn, ancestor_fn=ancestor_fn,
        )
        results.append(res)
        if res.status != "skipped_guardrail":
            executed += 1
    return results


def build_default_turbo_convergence_hook(
    *,
    repo: str, repo_dir: str = "", ai_cmd: Sequence[str] | str = "",
    state_path: Optional[Path] = None,
    downstream_context_fn: Optional[Callable[[str, Sequence[int]], Tuple[str, bool]]] = None,
    ancestor_context_fn: Optional[Callable[..., Tuple[str, bool]]] = None,
    default_branch: str = "main",
) -> Optional[Callable[[Any, Any], List[ConvergenceExecutionResult]]]:
    """Build the production TurboSupervisor convergence_hook_fn when configured."""
    branch = validate_git_branch_name(default_branch)
    eff_repo_dir = (
        repo_dir or os.environ.get("AIMBA_CONVERGENCE_REPO_DIR") or os.environ.get("AIMBA_GIT_REFERENCE_REPO") or ""
    ).strip()
    eff_ai_cmd = ai_cmd or (os.environ.get("AIMBA_CONVERGENCE_AI_CMD") or "").strip()
    if not (eff_repo_dir and eff_ai_cmd):
        return None

    def _hook(outcome: Any, identity: Any) -> List[ConvergenceExecutionResult]:
        summary = getattr(outcome, "summary", None) or {}
        ancestors = [
            a if isinstance(a, BlockingAncestor) else BlockingAncestor(**a)
            for a in (summary.get("blocking_ancestors") or ())
            if isinstance(a, (BlockingAncestor, Mapping))
        ]
        if not ancestors:
            return []
        release_branch = str(getattr(identity, "today_branch", "") or "")
        fetch_specs = [(f"+refs/heads/{branch}:refs/remotes/origin/{branch}", branch)]
        if release_branch and release_branch != branch:
            fetch_specs.append((f"+refs/heads/{release_branch}:refs/remotes/origin/{release_branch}", release_branch))
        for refspec, label in fetch_specs:
            proc = _default_run_git(eff_repo_dir, ["fetch", "origin", refspec])
            if proc.returncode != 0:
                raise RuntimeError(f"Fail-Closed: git fetch origin {label} failed: {proc.stderr.strip()}")
        raw_reasons = summary.get("ejection_reasons_by_sha")
        return run_transient_convergence_hook(
            repo=repo, release_branch=release_branch, repo_dir=eff_repo_dir,
            blocking_ancestors=ancestors, ai_cmd=eff_ai_cmd, state_path=state_path,
            ejection_reasons_by_sha=raw_reasons if isinstance(raw_reasons, Mapping) else None,
            downstream_context_fn=downstream_context_fn, ancestor_context_fn=ancestor_context_fn,
            default_branch=branch,
        )

    return _hook
