"""Production entry adapter for the reviewed, decoupled promotion pipeline."""
from __future__ import annotations

import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from release_train_promotion_split import PromotionCandidate, PromotionSplitResult, promote_decoupled_batch


def promote_approved_candidates(
    gh: Any,
    *,
    repo: str,
    repo_dir: str,
    lock_path: Path,
    today_branch: str,
    tag_base: str,
    expected_main_sha: str,
    accepted_prs: Sequence[int],
    candidate_prs: Sequence[Any],
    required_checks: Sequence[str],
    review_verifier: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]],
    batch_size: int,
    timeout_per_pr: int,
    now: datetime,
    wait_for_checks: Callable[..., Tuple[bool, List[str]]],
    on_promotion_started: Callable[[], None],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    run_phase2_promotion: Callable[..., str],
    owner_approval_callback: Callable[[str, Sequence[int]], Tuple[str, Any, Sequence[int]]],
) -> PromotionSplitResult:
    """Prepare candidates, obtain exact-target A-I approval, then execute Phase 2."""
    accepted_set = set(accepted_prs)
    candidates = [
        PromotionCandidate(
            sha=pr.head_sha,
            pr_number=pr.number,
            head_sha=pr.head_sha,
            comments=pr.comments,
            subject=pr.title,
        )
        for pr in candidate_prs
        if pr.number in accepted_set
    ]
    if not candidates:
        return PromotionSplitResult(
            promoted=False, main_before=expected_main_sha, promoted_main=expected_main_sha,
            today_branch=today_branch, release_tag=None, accepted_prs=(), accepted_shas=(),
            skipped_idempotent_prs=(), ejected=(), diagnostics=("no_candidates",),
        )

    staging_branch = today_branch.replace("release/", "release-staging/split-", 1) + "-" + uuid.uuid4().hex[:10]
    pr_by_sha = {pr.head_sha.lower(): pr.number for pr in candidate_prs if pr.number in accepted_set}
    staging_push_attempted = False
    last_remote_sha = ""

    def fetch_candidate_commit(sha: str) -> None:
        pr_number = pr_by_sha.get(str(sha).lower())
        if pr_number is None:
            raise RuntimeError(f"Fail-Closed: no trusted PR ref for candidate commit {str(sha)[:12]}")
        gh._git_remote(
            ["fetch", "--no-tags", "origin", f"refs/pull/{pr_number}/head"],
            cwd=repo_dir,
        )

    def verify_candidate_ci(candidate_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
        nonlocal staging_push_attempted, last_remote_sha
        expected = last_remote_sha
        gh._git_remote(
            ["push", f"--force-with-lease=refs/heads/{staging_branch}:{expected}", "origin", f"{candidate_sha}:refs/heads/{staging_branch}"],
            cwd=repo_dir,
        )
        staging_push_attempted = True
        last_remote_sha = candidate_sha
        return wait_for_checks(
            gh.get_check_runs,
            candidate_sha,
            required=required_checks,
            timeout_seconds=timeout_per_pr,
        )

    try:
        existing_ref = gh._git_remote(
            ["ls-remote", "--heads", "origin", f"refs/heads/{staging_branch}"],
            cwd=repo_dir,
        )
        if existing_ref.strip():
            raise RuntimeError(f"Fail-Closed: split CI staging branch already exists: {staging_branch}")
        return promote_decoupled_batch(
            gh,
            repo=repo,
            repo_dir=repo_dir,
            today_branch=today_branch,
            tag_base=tag_base,
            candidates=candidates,
            lock_path=lock_path,
            required_checks=required_checks,
            review_verifier=review_verifier,
            verify_candidate_ci=verify_candidate_ci,
            session_verifier=session_verifier,
            batch_size=batch_size,
            expected_main_sha=expected_main_sha,
            now=now,
            write_tx_checkpoint=write_tx_checkpoint,
            clear_tx_checkpoint=clear_tx_checkpoint,
            run_phase2_promotion_fn=run_phase2_promotion,
            on_promotion_started=on_promotion_started,
            fetch_candidate_commit=fetch_candidate_commit,
            owner_approval_callback=owner_approval_callback,
            staging_branch=staging_branch,
        )
    finally:
        if staging_push_attempted and last_remote_sha:
            try:
                current = gh._git_remote(
                    ["ls-remote", "--heads", "origin", f"refs/heads/{staging_branch}"],
                    cwd=repo_dir,
                ).strip().split()
                if not current or current[0].lower() != last_remote_sha.lower():
                    raise RuntimeError("remote staging ref moved; refusing to delete an unowned SHA")
                gh._git_remote(
                    ["push", f"--force-with-lease=refs/heads/{staging_branch}:{last_remote_sha}", "origin", f":refs/heads/{staging_branch}"],
                    cwd=repo_dir,
                    timeout=30,
                )
            except Exception as cleanup_exc:
                print(
                    f"WARNING: failed to delete split CI staging branch {staging_branch}: "
                    f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                    file=sys.stderr,
                )
