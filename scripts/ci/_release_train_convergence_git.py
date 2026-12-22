"""Worktree management, Gemini conflict resolution, and convergence PR text/prompt builders."""
from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Iterator, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_convergence_git", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_convergence_git", sys.modules[__name__])

try:
    from scripts.ci.release_train_convergence import (
        BlockingAncestor,
        ConvergenceDecision,
        build_convergence_attestation_block,
    )
    from scripts.ci._release_train_git_probes import run_replay_git
except ImportError:  # pragma: no cover
    from release_train_convergence import (  # type: ignore[no-redef]
        BlockingAncestor,
        ConvergenceDecision,
        build_convergence_attestation_block,
    )
    from _release_train_git_probes import run_replay_git  # type: ignore[no-redef]


def _default_run_git(repo_dir: str, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return run_replay_git(repo_dir, args)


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
            ConflictContext,
            _apply_and_verify_conflict_resolution,
            _collect_safe_conflict_files,
            build_revert_conflict_resolution_prompt,
            default_ai_conflict_resolver,
        )
    except ImportError:  # pragma: no cover
        from release_train_main_sync import (  # type: ignore[no-redef]
            ConflictContext,
            _apply_and_verify_conflict_resolution,
            _collect_safe_conflict_files,
            build_revert_conflict_resolution_prompt,
            default_ai_conflict_resolver,
        )
    root = Path(repo_dir).resolve()
    conflict_files, error_action, detail = _collect_safe_conflict_files(root, conflicts)
    if conflict_files is None:
        return error_action or "unsupported_conflict_type", detail
    head = _default_run_git(repo_dir, ["rev-parse", "HEAD"])
    diff = _default_run_git(repo_dir, ["show", "--stat", "--patch", target_sha])
    if head.returncode != 0 or diff.returncode != 0:
        return "context_unavailable", "could not collect commit/release context for Gemini"
    ctx = ConflictContext(
        repo=repo,
        active_release_branch=release_branch,
        main_sha=target_sha,
        release_sha=head.stdout.strip(),
        conflict_files=conflict_files,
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
    """Run `git revert --no-commit` and invoke optional Gemini conflict resolver on conflict."""
    del target_subject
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


class WorktreeCleanupError(RuntimeError):
    """Raised Fail-Closed when isolated worktree or branch cleanup fails."""


def _is_worktree_registered(
    repo_dir: str,
    wt_dir: str,
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]],
) -> Tuple[bool, str]:
    proc = git_fn(repo_dir, ["worktree", "list", "--porcelain"])
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
        return True, f"worktree_list_failed: {err}"
    targets = {os.path.normpath(wt_dir), os.path.normpath(str(Path(wt_dir).resolve()))}
    for line in proc.stdout.splitlines():
        if line.startswith("worktree "):
            listed = line[len("worktree "):].strip()
            if os.path.normpath(listed) in targets:
                return True, f"dangling_worktree_metadata({wt_dir})"
    return False, ""


@contextlib.contextmanager
def _isolated_worktree(
    repo_dir: str,
    base_ref: str,
    git_fn: Callable[[str, Sequence[str]], subprocess.CompletedProcess[str]],
    branch_name: str = "",
) -> Iterator[Tuple[Optional[str], str]]:
    """Create a detached temporary git worktree so caller's `repo_dir` is never mutated."""
    git_fn(repo_dir, ["worktree", "prune", "--expire=now"])
    wt_dir = tempfile.mkdtemp(prefix="art_conv_wt_")
    add = git_fn(repo_dir, ["worktree", "add", "--detach", wt_dir, base_ref])
    if add.returncode != 0:
        shutil.rmtree(wt_dir, ignore_errors=True)
        yield None, f"worktree_add_failed: {add.stderr.strip()}"
        return
    try:
        yield wt_dir, ""
    finally:
        cleanup_errors: List[str] = []
        rm = git_fn(repo_dir, ["worktree", "remove", "--force", wt_dir])
        if rm.returncode != 0:
            rm_err = (rm.stderr or rm.stdout or f"rc={rm.returncode}").strip()
            if Path(wt_dir).exists():
                try:
                    shutil.rmtree(wt_dir)
                except OSError as exc:
                    cleanup_errors.append(f"rmtree_failed({wt_dir}): {exc}")
            prune = git_fn(repo_dir, ["worktree", "prune", "--expire=now"])
            if prune.returncode != 0:
                prune_err = (prune.stderr or prune.stdout or f"rc={prune.returncode}").strip()
                cleanup_errors.append(f"worktree_prune_failed: {prune_err}")
            if Path(wt_dir).exists():
                cleanup_errors.append(f"worktree_dir_still_exists({wt_dir}): {rm_err}")
            still_reg, reg_err = _is_worktree_registered(repo_dir, wt_dir, git_fn)
            if still_reg:
                cleanup_errors.append(reg_err or f"dangling_worktree_metadata({wt_dir}): {rm_err}")
        elif Path(wt_dir).exists():
            try:
                shutil.rmtree(wt_dir)
            except OSError as exc:
                cleanup_errors.append(f"residual_rmtree_failed({wt_dir}): {exc}")
        if branch_name:
            ref_check = git_fn(repo_dir, ["show-ref", "--verify", "--quiet", f"refs/heads/{branch_name}"])
            if ref_check.returncode == 0:
                bd = git_fn(repo_dir, ["branch", "-D", branch_name])
                if bd.returncode != 0:
                    bd_err = (bd.stderr or bd.stdout or f"rc={bd.returncode}").strip()
                    cleanup_errors.append(f"branch_delete_failed({branch_name}): {bd_err}")
            elif ref_check.returncode != 1:
                ref_err = (ref_check.stderr or ref_check.stdout or f"rc={ref_check.returncode}").strip()
                cleanup_errors.append(f"branch_ref_check_failed({branch_name}): {ref_err}")
        if cleanup_errors:
            raise WorktreeCleanupError("; ".join(cleanup_errors))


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

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def parse_ai_convergence_decision(
    raw_text: str, *, target_sha: str, target_pr: Optional[int],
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
            action="escalate", target_sha=clean_sha, target_pr=target_pr,
            reason="ai_decision_parse_failed: non-JSON output (Fail-Closed)",
        )
    if not isinstance(data, Mapping):
        return ConvergenceDecision(
            action="escalate", target_sha=clean_sha, target_pr=target_pr,
            reason="ai_decision_parse_failed: expected JSON object (Fail-Closed)",
        )
    action = str(data.get("action") or "").strip().lower()
    reason = " ".join(str(data.get("reason") or "").split()).strip()
    if action not in ("attest", "revert", "escalate") or not reason:
        return ConvergenceDecision(
            action="escalate", target_sha=clean_sha, target_pr=target_pr,
            reason=f"ai_decision_invalid: action={action!r} reason_present={bool(reason)} (Fail-Closed)",
        )
    attested = (clean_sha,) if action in ("attest", "revert") else ()
    return ConvergenceDecision(
        action=action, target_sha=clean_sha, target_pr=target_pr, reason=reason, attested_commits=attested,
    )
