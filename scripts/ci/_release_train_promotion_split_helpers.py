"""Private stdlib-only helpers for release_train_promotion_split."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Pattern, Sequence, Set, Tuple


def _resolve_candidate_commit_object(
    repo_dir: str,
    sha: str,
    fetch_commit: Optional[Callable[[str], Any]],
    run_git_fn: Callable[..., Any],
) -> Any:
    resolved = run_git_fn(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
    if resolved.returncode != 0 and fetch_commit is not None:
        try:
            fetch_commit(sha)
        except Exception:
            pass
        resolved = run_git_fn(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
    return resolved


def _is_open_pr_idempotent(
    cand: Any,
    sha: str,
    repo_dir: str,
    base_sha: str,
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    seen_in_batch: Set[str],
    *,
    patch_id_fn: Callable[[str, str], Optional[str]],
    resolve_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    isolated_failure_cls: type,
) -> Tuple[str, Optional[Any]]:
    commit_shas, err = resolve_commits_fn(repo_dir, cand, base_sha, exclude_refs=exclude_refs)
    if err is not None:
        return "invalid", isolated_failure_cls(
            pr_number=cand.pr_number, sha=sha, stage="validation", reason=err,
        )
    raw_pids = [patch_id_fn(csha, repo_dir) for csha in commit_shas]
    if any(p is None for p in raw_pids):
        seen_in_batch.update(p for p in raw_pids if p is not None)
        return "remaining", None
    pids = [p for p in raw_pids if p is not None]
    if raw_pids and all(p in promoted_patch_ids or p in seen_in_batch for p in pids):
        return "skipped", None
    seen_in_batch.update(pids)
    return "remaining", None


def classify_candidate_idempotency(
    cand: Any,
    repo_dir: str,
    promoted_patch_ids: Set[str],
    seen_in_batch: Set[str],
    *,
    fetch_commit: Optional[Callable[[str], Any]],
    base_sha: Optional[str],
    exclude_refs: Sequence[str],
    hex40_re: Pattern[str],
    run_git_fn: Callable[..., Any],
    patch_id_fn: Callable[[str, str], Optional[str]],
    resolve_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    isolated_failure_cls: type,
) -> Tuple[str, Optional[Any]]:
    sha = str(cand.sha or "").strip().lower()
    if not hex40_re.fullmatch(sha):
        return "invalid", isolated_failure_cls(
            pr_number=cand.pr_number,
            sha=str(cand.sha or ""),
            stage="validation",
            reason="candidate commit SHA is not a valid 40-char hex SHA",
        )
    resolved = _resolve_candidate_commit_object(repo_dir, sha, fetch_commit, run_git_fn)
    if resolved.returncode != 0:
        return "invalid", isolated_failure_cls(
            pr_number=cand.pr_number,
            sha=sha,
            stage="validation",
            reason=f"candidate commit object unavailable: {resolved.stderr.strip() or sha[:12]}",
        )
    if base_sha is not None and cand.is_open_pr:
        return _is_open_pr_idempotent(
            cand, sha, repo_dir, base_sha, exclude_refs, promoted_patch_ids, seen_in_batch,
            patch_id_fn=patch_id_fn, resolve_commits_fn=resolve_commits_fn,
            isolated_failure_cls=isolated_failure_cls,
        )
    pid = patch_id_fn(sha, repo_dir)
    if pid is not None and (pid in promoted_patch_ids or pid in seen_in_batch):
        return "skipped", None
    if pid is not None:
        seen_in_batch.add(pid)
    return "remaining", None


def verify_single_candidate_evidence(
    cand: Any,
    *,
    repo: str,
    repo_dir: str,
    review_verifier: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]],
    fetch_commit: Optional[Callable[[str], Any]],
    run_git_fn: Callable[..., Any],
    verify_evidence_fn: Callable[..., Tuple[bool, str, Any]],
    cherry_pick_footer_re: Pattern[str],
) -> Tuple[bool, str]:
    ok, reason, _verified_via = verify_evidence_fn(
        cand.comments, cand.head_sha, cand.sha,
        review_verifier=review_verifier, session_verifier=session_verifier,
        pr_number=cand.pr_number, repo=repo, repo_dir=repo_dir, fetch_commit=fetch_commit,
    )
    if ok or cand.is_open_pr:
        return ok, reason
    msg_proc = run_git_fn(repo_dir, ["show", "-s", "--format=%B", cand.sha])
    match = cherry_pick_footer_re.search(msg_proc.stdout or "") if msg_proc.returncode == 0 else None
    if not match:
        return ok, reason
    src_sha = match.group(1).lower()
    if run_git_fn(repo_dir, ["rev-parse", "--verify", f"{src_sha}^{{commit}}"]).returncode != 0:
        return ok, reason
    ok, reason, _verified_via = verify_evidence_fn(
        cand.comments, cand.head_sha, src_sha,
        review_verifier=review_verifier, session_verifier=session_verifier,
        pr_number=cand.pr_number, repo=repo, repo_dir=repo_dir, fetch_commit=fetch_commit,
    )
    return ok, reason


def execute_phase2_split_promotion(
    gh: Any,
    *,
    repo: str,
    repo_dir: str,
    today_branch: str,
    tag_base: str,
    main_before: str,
    target_sha: str,
    accepted_candidates: Sequence[Any],
    accepted_prs: Sequence[int],
    skipped_idempotent: Sequence[Any],
    all_ejected: Sequence[Any],
    diagnostics: Sequence[str],
    owner_rejection_metadata: Dict[int, Dict[str, str]],
    today_snapshot_sha: Optional[str],
    effective_partial: bool,
    lock_path: Path,
    required_checks: Sequence[str],
    now: Optional[datetime],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    run_phase2_promotion_fn: Callable[..., str],
    on_promotion_started: Optional[Callable[[], None]],
    format_release_notes_fn: Callable[..., str],
    promotion_split_result_cls: type,
) -> Any:
    release_notes = format_release_notes_fn(
        tag=tag_base,
        today_branch=today_branch,
        next_branch="",
        main_before=main_before,
        main_after=target_sha,
        accepted=accepted_prs,
        ejected=[{"number": f.pr_number, "reason": f"{f.stage}: {f.reason}"} for f in all_ejected],
        skipped=[(c.pr_number, "already_promoted_patch_id") for c in skipped_idempotent],
    )
    phase2_tx: Dict[str, Any] = {
        "repo": repo,
        "today_branch": today_branch,
        "next_branch": "",
        "tag_base": tag_base,
        "main_before": main_before,
        "target_sha": target_sha,
        "accepted": accepted_prs,
        "release_notes": release_notes,
        "completed_stages": [],
        "partial_batch": effective_partial,
    }
    if today_snapshot_sha is not None and not effective_partial:
        phase2_tx["expected_today_sha"] = today_snapshot_sha
    write_tx_checkpoint(lock_path, phase2_tx)
    if on_promotion_started is not None:
        on_promotion_started()
    release_tag = run_phase2_promotion_fn(
        gh, repo_dir, phase2_tx, lock_path, required_checks,
        write_tx_checkpoint, clear_tx_checkpoint,
        lambda _gh, _old, _new: [],
        now=now,
    )
    return promotion_split_result_cls(
        promoted=True,
        main_before=main_before,
        promoted_main=target_sha,
        today_branch=today_branch,
        release_tag=release_tag,
        accepted_prs=tuple(accepted_prs),
        accepted_shas=tuple(c.sha for c in accepted_candidates),
        skipped_idempotent_prs=tuple(c.pr_number for c in skipped_idempotent),
        ejected=tuple(all_ejected),
        diagnostics=tuple(diagnostics),
        owner_rejection_metadata=owner_rejection_metadata,
        today_branch_converged=bool(phase2_tx.get("today_branch_converged", True)),
        issue_close_summary=dict(phase2_tx.get("issue_close_summary") or {}),
    )
