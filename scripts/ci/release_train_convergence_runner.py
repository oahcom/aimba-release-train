"""Automated post-commit convergence runner (Issue #324 Part 2).

Unifies automated retroactive attestation and automated revert (with optional
Gemini conflict resolution) behind a single Fail-Closed state machine. All
generated convergence PRs target the active `release/*` branch and MUST pass
standard `pr-gate` CI + independent V2 review + Owner gate before merging.
"""
from __future__ import annotations

import contextlib
import fcntl
import inspect
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci.release_train_convergence import (
        BlockingAncestor,
        ConvergenceDecision,
        DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
        HARD_NON_CONVERGEABLE_LABELS,
        build_convergence_attestation_block,
        check_convergence_guardrails,
    )
    from scripts.ci.release_train_convergence_evidence import (
        default_downstream_context, default_ancestor_context, collect_convergence_context,
    )
except ImportError:  # pragma: no cover
    from release_train_convergence import (  # type: ignore[no-redef]
        BlockingAncestor,
        ConvergenceDecision,
        DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
        HARD_NON_CONVERGEABLE_LABELS,
        build_convergence_attestation_block,
        check_convergence_guardrails,
    )
    from release_train_convergence_evidence import (  # type: ignore[no-redef]
        default_downstream_context, default_ancestor_context, collect_convergence_context,
    )

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)
_DEFAULT_STATE_FILENAME = "convergence_attempts_state.json"


class ConvergenceStateError(RuntimeError):
    """Raised Fail-Closed when convergence attempt state cannot be safely read."""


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
    except (OSError, ValueError) as exc:
        raise ConvergenceStateError(f"corrupt_attempt_state_fail_closed: {exc}") from exc
    if not isinstance(data, dict):
        raise ConvergenceStateError("corrupt_attempt_state_fail_closed: expected JSON object")
    for sha_key, entry in data.items():
        if not isinstance(sha_key, str) or not isinstance(entry, dict):
            raise ConvergenceStateError(
                f"corrupt_attempt_state_fail_closed: invalid entry for key {sha_key!r}"
            )
        if "attempts" in entry:
            attempts_val = entry["attempts"]
            if isinstance(attempts_val, bool) or not isinstance(attempts_val, int) or attempts_val < 0:
                raise ConvergenceStateError(
                    f"corrupt_attempt_state_fail_closed: invalid attempts {attempts_val!r} for {sha_key}"
                )
        if "last_status" in entry and not isinstance(entry["last_status"], str):
            raise ConvergenceStateError(
                f"corrupt_attempt_state_fail_closed: invalid last_status for {sha_key}"
            )
    return data


@contextlib.contextmanager
def _locked_attempt_state(state_path: Optional[Path]) -> Iterator[None]:
    if state_path is None:
        yield
        return
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = state_path.with_suffix(".lock")
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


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


def default_gemini_conflict_resolver(
    repo_dir: str, target_sha: str, conflicts: Sequence[str], *,
    repo: str, release_branch: str, ai_cmd: Sequence[str] | str,
) -> Tuple[str, str]:
    """Adapt the shared main-sync Gemini resolver to isolated convergence revert worktrees."""
    try:
        from scripts.ci.release_train_main_sync import (
            ConflictContext, _apply_and_verify_conflict_resolution,
            _collect_safe_conflict_files, default_ai_conflict_resolver, build_revert_conflict_resolution_prompt,
        )
    except ImportError:  # pragma: no cover
        from release_train_main_sync import (  # type: ignore[no-redef]
            ConflictContext, _apply_and_verify_conflict_resolution,
            _collect_safe_conflict_files, default_ai_conflict_resolver, build_revert_conflict_resolution_prompt,
        )
    root = Path(repo_dir).resolve()
    for rel in conflicts:
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            return "unsafe_conflict_path", f"conflict path escapes worktree: {rel!r}"
        unresolved = root / rel_path
        if unresolved.is_symlink():
            return "unsupported_conflict_file", f"symlink conflict file: {rel}"
        try:
            unresolved.resolve().relative_to(root)
        except ValueError:
            return "unsafe_conflict_path", f"conflict path escapes worktree: {rel!r}"
    conflict_files, error_action, detail = _collect_safe_conflict_files(root, conflicts)
    if conflict_files is None:
        return error_action or "unsupported_conflict_type", detail
    head = _default_run_git(repo_dir, ["rev-parse", "HEAD"])
    diff = _default_run_git(repo_dir, ["show", "--stat", "--patch", target_sha])
    if head.returncode != 0 or diff.returncode != 0:
        return "context_unavailable", "could not collect commit/release context for Gemini"
    ctx = ConflictContext(
        repo=repo, active_release_branch=release_branch, main_sha=target_sha,
        release_sha=head.stdout.strip(), conflict_files=conflict_files,
        main_hotfix_diff=diff.stdout[:20000],
    )
    command = shlex.join(list(ai_cmd)) if not isinstance(ai_cmd, str) else ai_cmd
    try:
        resolved = default_ai_conflict_resolver(
            ctx, eval_cmd=command, prompt_builder_fn=build_revert_conflict_resolution_prompt,
        )
        _apply_and_verify_conflict_resolution(root, conflicts, resolved)
    except Exception as exc:
        return "resolver_failed", f"{type(exc).__name__}: {exc}"
    return "resolved", f"Gemini resolved {len(conflicts)} conflicted file(s)"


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


@contextlib.contextmanager
def _isolated_worktree(
    repo_dir: str,
    base_ref: str,
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]],
    branch_name: str = "",
) -> Iterator[Tuple[Optional[str], str]]:
    """Create a detached temporary git worktree so caller's `repo_dir` is never mutated."""
    wt_dir = tempfile.mkdtemp(prefix="art_conv_wt_")
    add = git_fn(repo_dir, ["worktree", "add", "--detach", wt_dir, base_ref])
    if add.returncode != 0:
        shutil.rmtree(wt_dir, ignore_errors=True)
        yield None, f"worktree_add_failed: {add.stderr.strip()}"
        return
    try:
        yield wt_dir, ""
    finally:
        git_fn(repo_dir, ["worktree", "remove", "--force", wt_dir])
        if branch_name:
            git_fn(repo_dir, ["branch", "-D", branch_name])
        shutil.rmtree(wt_dir, ignore_errors=True)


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
            return ConvergenceExecutionResult(
                status="skipped_guardrail",
                action=decision.action,
                target_sha=decision.target_sha,
                target_pr=decision.target_pr,
                reason=str(exc),
            )
        prev_entry = state_data.get(decision.target_sha) or {}
        prior_attempts = int(prev_entry.get("attempts") or 0)
        if decision.action == "escalate" and prev_entry.get("last_status") == "escalated":
            return ConvergenceExecutionResult(
                status="skipped_guardrail",
                action="escalate",
                target_sha=decision.target_sha,
                target_pr=decision.target_pr,
                reason="already_escalated",
            )
        eff_has_inflight = bool(has_inflight_pr) or (
            bool(inflight_pr_fn(repo, decision.target_sha)) if inflight_pr_fn is not None else False
        )
        ok_guard, guard_reason = check_convergence_guardrails(
            decision,
            target_subject=target_subject,
            prior_attempts=prior_attempts,
            max_attempts=max_attempts,
            has_inflight_pr=eff_has_inflight,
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
            try:
                if escalate_fn is not None:
                    escalate_fn(decision.target_pr, decision.target_sha, decision.reason)
            except Exception as exc:
                _record_attempt(state_path, decision.target_sha, status="failed")
                return ConvergenceExecutionResult(
                    status="failed",
                    action="escalate",
                    target_sha=decision.target_sha,
                    target_pr=decision.target_pr,
                    reason=f"escalation_failed: {exc}",
                )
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
        with _isolated_worktree(repo_dir, eff_base, git_fn, branch_name=branch_name if cleanup_branch else "") as (wt_dir, wt_err):
            if wt_dir is None:
                _record_attempt(state_path, decision.target_sha, status="failed")
                return ConvergenceExecutionResult(
                    status="failed",
                    action=decision.action,
                    target_sha=decision.target_sha,
                    target_pr=decision.target_pr,
                    branch_name=branch_name,
                    reason=wt_err,
                )
            co = git_fn(wt_dir, ["checkout", "-B", branch_name])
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
                    repo_dir=wt_dir,
                    target_subject=target_subject,
                    git_fn=git_fn,
                    conflict_resolver_fn=conflict_resolver_fn,
                )
                if not rev_ok:
                    try:
                        if escalate_fn is not None:
                            escalate_fn(decision.target_pr, decision.target_sha, rev_detail)
                    except Exception as exc:
                        _record_attempt(state_path, decision.target_sha, status="failed")
                        return ConvergenceExecutionResult(
                            status="failed",
                            action="revert",
                            target_sha=decision.target_sha,
                            target_pr=decision.target_pr,
                            branch_name=branch_name,
                            reason=f"{rev_detail}; escalation_failed: {exc}",
                        )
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
            commit_args = (
                ["commit", "--allow-empty", "-m", commit_msg]
                if decision.action == "attest"
                else ["commit", "-m", commit_msg]
            )
            cm = git_fn(wt_dir, commit_args)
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

            try:
                pr_url = _invoke_open_pr(open_pr_fn, repo, release_branch, branch_name, title, pr_body, wt_dir) if open_pr_fn is not None else ""
            except Exception as exc:
                _record_attempt(state_path, decision.target_sha, status="failed")
                return ConvergenceExecutionResult(
                    status="failed",
                    action=decision.action,
                    target_sha=decision.target_sha,
                    target_pr=decision.target_pr,
                    branch_name=branch_name,
                    reason=f"open_pr_failed: {exc}",
                )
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


def build_convergence_prompt(
    ancestor: BlockingAncestor, *, commit_diff: str = "", ejection_reason: str = "",
    release_branch: str = "", diff_truncated: bool = False,
    downstream_context: str = "", downstream_context_complete: bool = False,
    ancestor_context: str = "", ancestor_context_complete: bool = False,
) -> str:
    """Build an evidence-aware Gemini convergence decision prompt."""
    pr_tag = f"#{ancestor.pr_number}" if ancestor.pr_number else "(bare commit)"
    return (
        "You are the AIMBA Release Train convergence evaluator (Issue #324).\n"
        "Decide exactly ONE action for the blocking ancestor commit below: attest, revert, or escalate.\n"
        "Rules:\n"
        "- NEVER revert merely because of a single flaky CI failure, evidence-only ejection, or when downstream PRs still depend on this commit.\n"
        "- Choose attest when the commit is valid business/infra work that should be preserved via retroactive attestation.\n"
        "- Choose revert ONLY when the commit has zero remaining business value and should cancel out.\n"
        "- Choose escalate if uncertain or risky.\n"
        "- A revert requires complete, untruncated ancestor diff, complete ancestor A PR/Issue/ejection/main-replacement evidence, AND complete downstream PR evidence.\n"
        'Respond ONLY with JSON: {"action": "attest"|"revert"|"escalate", "reason": "<concise reason>"}\n\n'
        f"Release branch: {release_branch}\n"
        f"Target commit: {ancestor.sha} ({pr_tag}) {ancestor.subject}\n"
        f"Labels: {', '.join(ancestor.labels) or 'none'}\n"
        f"Ejection reason: {ejection_reason or 'unknown'}\n"
        f"Blocked downstream PRs: {list(ancestor.downstream_prs)}\n"
        f"Overlapping files: {list(ancestor.overlapping_files)}\n"
        f"diff_truncated: {bool(diff_truncated)}\n"
        f"downstream_context_complete: {bool(downstream_context_complete)}\n"
        f"ancestor_context_complete: {bool(ancestor_context_complete)}\n"
        f"Ancestor A evidence (bounded):\n{ancestor_context[:10000]}\n"
        f"Downstream PR evidence (bounded):\n{downstream_context[:12000]}\n"
        f"Ancestor diff excerpt:\n{commit_diff[:6000]}\n"
    )


def call_convergence_ai_cmd(
    prompt: str,
    *,
    ai_cmd: Sequence[str] | str,
    timeout_seconds: float = 90.0,
) -> str:
    """Invoke an external AI CLI command (stdin prompt -> stdout JSON), Fail-Closed on error."""
    argv = shlex.split(ai_cmd) if isinstance(ai_cmd, str) else list(ai_cmd)
    if not argv:
        return ""
    try:
        proc = subprocess.run(
            argv,
            input=prompt,
            capture_output=True,
            text=True,
            check=False,
            timeout=max(5.0, float(timeout_seconds)),
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout if proc.returncode == 0 else ""


def _invoke_open_pr(
    fn: Callable[..., str],
    repo: str,
    release_branch: str,
    branch_name: str,
    title: str,
    pr_body: str,
    wt_dir: str,
) -> str:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return fn(repo, release_branch, branch_name, title, pr_body)
    if "repo_dir" in params and params["repo_dir"].kind == inspect.Parameter.KEYWORD_ONLY:
        return fn(repo, release_branch, branch_name, title, pr_body, repo_dir=wt_dir)
    if len(params) >= 6:
        return fn(repo, release_branch, branch_name, title, pr_body, wt_dir)
    return fn(repo, release_branch, branch_name, title, pr_body)


def default_has_inflight_pr(repo: str, target_sha: str) -> bool:
    """Check GitHub for an open convergence PR for `target_sha`; Fail-Closed (True) on query error."""
    short_sha = str(target_sha or "").strip()[:10]
    if not short_sha:
        return True
    try:
        proc = subprocess.run(
            [
                "gh", "pr", "list",
                "--repo", repo,
                "--state", "open",
                "--search", short_sha,
                "--json", "number,headRefName",
                "--limit", "20",
            ],
            capture_output=True, text=True, check=False, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    if proc.returncode != 0:
        return True
    try:
        items = json.loads(proc.stdout or "[]")
    except ValueError:
        return True
    if not isinstance(items, list):
        return True
    for item in items:
        if isinstance(item, Mapping):
            head = str(item.get("headRefName") or "")
            if head.startswith("chore/converge-") and short_sha in head:
                return True
    return False


def default_open_convergence_pr(
    repo: str,
    release_branch: str,
    branch_name: str,
    title: str,
    pr_body: str,
    *,
    repo_dir: str,
) -> str:
    """Push the convergence branch and open a PR targeting `release_branch` via `gh`."""
    push = _default_run_git(repo_dir, ["push", "-u", "origin", branch_name])
    if push.returncode != 0:
        raise RuntimeError(f"git push failed: {push.stderr.strip()}")
    proc = subprocess.run(
        [
            "gh", "pr", "create",
            "--repo", repo,
            "--base", release_branch,
            "--head", branch_name,
            "--title", title,
            "--body", pr_body,
        ],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        # A deterministic convergence branch may already back an open PR if
        # another runner won the create race. Never delete a branch we did not
        # prove is orphaned; first reconcile an existing PR by exact head name.
        existing = subprocess.run(
            [
                "gh", "pr", "list",
                "--repo", repo,
                "--state", "open",
                "--head", branch_name,
                "--json", "url",
                "--limit", "1",
            ],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if existing.returncode == 0:
            try:
                items = json.loads(existing.stdout or "[]")
            except ValueError:
                items = []
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, Mapping) and str(item.get("url") or "").strip():
                        return str(item["url"]).strip()
        raise RuntimeError(f"gh pr create failed: {proc.stderr.strip()}")
    return proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""


def default_escalate_convergence(
    repo: str,
    target_pr: Optional[int],
    target_sha: str,
    reason: str,
) -> None:
    """Annotate a downstream PR when present; bare-commit escalation is persisted by the caller."""
    if not target_pr:
        # The caller records the durable escalated state; a bare commit has no PR to annotate.
        return
    marker = f"[release-train-convergence] Escalated `{target_sha[:12]}`"
    view = subprocess.run(
        ["gh", "pr", "view", str(target_pr), "--repo", repo, "--json", "comments"],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if view.returncode == 0:
        try:
            comments = (json.loads(view.stdout or "{}") or {}).get("comments") or []
            if any(isinstance(c, Mapping) and marker in str(c.get("body") or "") for c in comments):
                return
        except ValueError:
            pass
    edit = subprocess.run(
        ["gh", "pr", "edit", str(target_pr), "--repo", repo, "--add-label", "needs-owner-triage"],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if edit.returncode != 0:
        raise RuntimeError(f"gh pr edit failed: {edit.stderr.strip()}")
    body = f"[release-train-convergence] Escalated `{target_sha[:12]}` for Owner triage: {reason}"
    comment = subprocess.run(
        ["gh", "pr", "comment", str(target_pr), "--repo", repo, "--body", body],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if comment.returncode != 0:
        raise RuntimeError(f"gh pr comment failed: {comment.stderr.strip()}")


def run_transient_convergence_hook(
    *,
    repo: str,
    release_branch: str,
    repo_dir: str,
    blocking_ancestors: Sequence[BlockingAncestor],
    ai_cmd: Sequence[str] | str = "",
    base_ref: str = "",
    state_path: Optional[Path] = None,
    max_per_cycle: int = 1,
    ai_eval_fn: Optional[Callable[[str], str]] = None,
    open_pr_fn: Optional[Callable[..., str]] = None,
    escalate_fn: Optional[Callable[[Optional[int], str, str], None]] = None,
    conflict_resolver_fn: Optional[Callable[[str, str, Sequence[str]], Tuple[str, str]]] = None,
    inflight_pr_fn: Optional[Callable[[str, str], bool]] = None,
    ejection_reasons_by_sha: Optional[Mapping[str, str]] = None,
    downstream_context_fn: Optional[Callable[[str, Sequence[int]], Tuple[str, bool]]] = None,
    ancestor_context_fn: Optional[Callable[..., Tuple[str, bool]]] = None,
) -> List[ConvergenceExecutionResult]:
    """Evaluate and execute up to `max_per_cycle` blocking ancestors on `transient_replay_blocked`."""
    results: List[ConvergenceExecutionResult] = []
    eval_fn = ai_eval_fn or (
        (lambda p: call_convergence_ai_cmd(p, ai_cmd=ai_cmd)) if ai_cmd else None
    )
    if eval_fn is None or not blocking_ancestors:
        return results
    if state_path is not None:
        eff_state_path = state_path
    else:
        git_dir_proc = _default_run_git(
            repo_dir, ["rev-parse", "--path-format=absolute", "--git-common-dir"],
        )
        if git_dir_proc.returncode != 0 or not git_dir_proc.stdout.strip():
            raise RuntimeError(
                f"Fail-Closed: cannot resolve convergence state directory for {repo_dir}: "
                f"{git_dir_proc.stderr.strip()}"
            )
        eff_state_path = Path(git_dir_proc.stdout.strip()) / _DEFAULT_STATE_FILENAME
    eff_open_pr = open_pr_fn or (
        lambda r, rb, br, t, b, wt: default_open_convergence_pr(r, rb, br, t, b, repo_dir=wt)
    )
    eff_escalate = escalate_fn or (
        lambda pr_num, sha, rsn: default_escalate_convergence(repo, pr_num, sha, rsn)
    )
    eff_inflight = inflight_pr_fn or default_has_inflight_pr
    reasons_map = ejection_reasons_by_sha or {}
    if any(str(k).startswith(("scan_incomplete:", "__")) for k in reasons_map):
        first = blocking_ancestors[0]
        return [ConvergenceExecutionResult(
            status="skipped_guardrail", action="escalate", target_sha=first.sha, target_pr=first.pr_number, reason="ancestor_scan_incomplete",
        )]
    budget = max(1, int(max_per_cycle))
    executed = 0
    for ancestor in blocking_ancestors:
        if executed >= budget:
            break
        ancestor_labels = {str(lb).strip().lower() for lb in ancestor.labels if str(lb).strip()}
        if ancestor_labels & HARD_NON_CONVERGEABLE_LABELS:
            results.append(ConvergenceExecutionResult(
                status="skipped_guardrail",
                action="escalate",
                target_sha=ancestor.sha,
                target_pr=ancestor.pr_number,
                reason="hard_non_convergeable_label",
            ))
            continue
        try:
            with _locked_attempt_state(eff_state_path):
                pre_state = _load_attempt_state(eff_state_path)
        except ConvergenceStateError as exc:
            results.append(ConvergenceExecutionResult(
                status="skipped_guardrail",
                action="escalate",
                target_sha=ancestor.sha,
                target_pr=ancestor.pr_number,
                reason=str(exc),
            ))
            continue
        prev_entry = pre_state.get(ancestor.sha) or {}
        pre_reason = ""
        if prev_entry.get("last_status") == "escalated":
            pre_reason = "already_escalated"
        elif int(prev_entry.get("attempts") or 0) >= DEFAULT_MAX_CONVERGENCE_ATTEMPTS:
            pre_reason = f"max_attempts_reached:{int(prev_entry.get('attempts') or 0)}/{DEFAULT_MAX_CONVERGENCE_ATTEMPTS}"
        elif eff_inflight(repo, ancestor.sha):
            pre_reason = "inflight_convergence_pr_exists"
        if pre_reason:
            results.append(ConvergenceExecutionResult(
                status="skipped_guardrail",
                action="escalate",
                target_sha=ancestor.sha,
                target_pr=ancestor.pr_number,
                reason=pre_reason,
            ))
            continue
        diff_proc = _default_run_git(repo_dir, ["show", "--stat", "--patch", ancestor.sha])
        diff_ok = diff_proc.returncode == 0
        full_diff = diff_proc.stdout if diff_ok else ""
        diff_truncated = len(full_diff) > 6000
        commit_diff_or_err = full_diff[:6000] if diff_ok else (diff_proc.stderr or "git show failed").strip()
        ejection_reason = str(reasons_map.get(ancestor.sha) or "")
        downstream_fn = downstream_context_fn or (lambda r, prs: default_downstream_context(r, prs))
        ancestor_fn = ancestor_context_fn or default_ancestor_context
        (downstream_text, downstream_complete, ancestor_text, ancestor_complete,
         callback_contract_error) = collect_convergence_context(
            repo, ancestor, ejection_reason, repo_dir, downstream_fn, ancestor_fn,
        )
        if callback_contract_error:
            decision = ConvergenceDecision(
                action="escalate", target_sha=ancestor.sha, target_pr=ancestor.pr_number,
                reason=callback_contract_error,
            )
        elif not diff_ok:
            decision = ConvergenceDecision(
                action="escalate", target_sha=ancestor.sha, target_pr=ancestor.pr_number,
                reason=f"failed_to_read_commit_diff: {commit_diff_or_err}",
            )
        else:
            prompt = build_convergence_prompt(
                ancestor, commit_diff=commit_diff_or_err, ejection_reason=ejection_reason,
                release_branch=release_branch, diff_truncated=diff_truncated,
                downstream_context=downstream_text, downstream_context_complete=downstream_complete,
                ancestor_context=ancestor_text, ancestor_context_complete=ancestor_complete,
            )
            try:
                raw_resp = eval_fn(prompt)
            except Exception as exc:
                results.append(ConvergenceExecutionResult(
                    status="failed",
                    action="escalate",
                    target_sha=ancestor.sha,
                    target_pr=ancestor.pr_number,
                    reason=f"ai_eval_failed: {type(exc).__name__}: {exc}",
                ))
                executed += 1
                continue
            if not str(raw_resp or "").strip():
                results.append(ConvergenceExecutionResult(
                    status="failed",
                    action="escalate",
                    target_sha=ancestor.sha,
                    target_pr=ancestor.pr_number,
                    reason="ai_eval_empty_response",
                ))
                executed += 1
                continue
            decision = parse_ai_convergence_decision(
                raw_resp,
                target_sha=ancestor.sha,
                target_pr=ancestor.pr_number,
            )
        if decision.action == "revert" and (diff_truncated or not downstream_complete or not ancestor_complete):
            decision = ConvergenceDecision(
                action="escalate", target_sha=decision.target_sha, target_pr=decision.target_pr,
                reason="revert_blocked_incomplete_evidence",
            )
        effective_conflict_resolver = conflict_resolver_fn
        if effective_conflict_resolver is None and ai_cmd:
            effective_conflict_resolver = lambda rdir, sha, paths: default_gemini_conflict_resolver(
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
            decision,
            repo=repo,
            release_branch=release_branch,
            repo_dir=repo_dir,
            target_subject=ancestor.subject,
            base_ref=base_ref,
            open_pr_fn=eff_open_pr,
            escalate_fn=effective_escalate,
            conflict_resolver_fn=effective_conflict_resolver,
            diff_truncated=diff_truncated,
            revert_evidence_complete=(downstream_complete and ancestor_complete),
            inflight_pr_fn=eff_inflight,
            state_path=eff_state_path,
            cleanup_branch=True,
        )
        if ancestor.pr_number is None and res.status == "escalated":
            res = ConvergenceExecutionResult(
                status="escalated", action=res.action, target_sha=res.target_sha,
                target_pr=None, pr_url=res.pr_url, branch_name=res.branch_name,
                reason=f"bare_commit_escalated: {res.reason}",
                conflict_resolved_by_ai=res.conflict_resolved_by_ai,
            )
        results.append(res)
        if res.status != "skipped_guardrail":
            executed += 1
    return results


def build_default_turbo_convergence_hook(
    *,
    repo: str,
    repo_dir: str = "",
    ai_cmd: Sequence[str] | str = "",
    state_path: Optional[Path] = None,
    downstream_context_fn: Optional[Callable[[str, Sequence[int]], Tuple[str, bool]]] = None,
    ancestor_context_fn: Optional[Callable[..., Tuple[str, bool]]] = None,
) -> Optional[Callable[[Any, Any], List[ConvergenceExecutionResult]]]:
    """Build the production TurboSupervisor convergence_hook_fn when configured."""
    eff_repo_dir = (
        repo_dir
        or os.environ.get("AIMBA_CONVERGENCE_REPO_DIR")
        or os.environ.get("AIMBA_GIT_REFERENCE_REPO")
        or ""
    ).strip()
    eff_ai_cmd = ai_cmd or (os.environ.get("AIMBA_CONVERGENCE_AI_CMD") or "").strip()
    if not (eff_repo_dir and eff_ai_cmd):
        return None

    def _hook(outcome: Any, identity: Any) -> List[ConvergenceExecutionResult]:
        summary = getattr(outcome, "summary", None) or {}
        raw_ancestors = summary.get("blocking_ancestors") or ()
        ancestors = [
            a if isinstance(a, BlockingAncestor) else BlockingAncestor(**a)
            for a in raw_ancestors
            if isinstance(a, (BlockingAncestor, Mapping))
        ]
        if not ancestors:
            return []
        release_branch = str(getattr(identity, "today_branch", "") or "")
        fetch_main = _default_run_git(
            eff_repo_dir,
            ["fetch", "origin", "+refs/heads/main:refs/remotes/origin/main"],
        )
        if fetch_main.returncode != 0:
            raise RuntimeError(
                f"Fail-Closed: git fetch origin main failed: {fetch_main.stderr.strip()}"
            )
        if release_branch and release_branch != "main":
            fetch_release = _default_run_git(
                eff_repo_dir,
                ["fetch", "origin", f"+refs/heads/{release_branch}:refs/remotes/origin/{release_branch}"],
            )
            if fetch_release.returncode != 0:
                raise RuntimeError(
                    f"Fail-Closed: git fetch origin {release_branch} failed: {fetch_release.stderr.strip()}"
                )
        return run_transient_convergence_hook(
            repo=repo,
            release_branch=release_branch,
            repo_dir=eff_repo_dir,
            blocking_ancestors=ancestors,
            ai_cmd=eff_ai_cmd,
            state_path=state_path,
            ejection_reasons_by_sha=summary.get("ejection_reasons_by_sha") if isinstance(summary.get("ejection_reasons_by_sha"), Mapping) else None,
            downstream_context_fn=downstream_context_fn,
            ancestor_context_fn=ancestor_context_fn,
        )

    return _hook
