"""Production entry adapter for the reviewed, decoupled promotion pipeline."""
from __future__ import annotations

import sys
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
) -> PromotionSplitResult:
    """Run per-candidate evidence/CI isolation only after the A-I approval gate succeeds."""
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
        raise RuntimeError("Fail-Closed: Owner gate approved a release with no attributable PR candidates")

    staging_branch = today_branch.replace("release/", "release-staging/split-", 1)
    pr_by_sha = {pr.head_sha.lower(): pr.number for pr in candidate_prs if pr.number in accepted_set}
    staging_push_attempted = False

    def fetch_candidate_commit(sha: str) -> None:
        pr_number = pr_by_sha.get(str(sha).lower())
        if pr_number is None:
            raise RuntimeError(f"Fail-Closed: no trusted PR ref for candidate commit {str(sha)[:12]}")
        gh._git_remote(
            ["fetch", "--no-tags", "origin", f"refs/pull/{pr_number}/head"],
            cwd=repo_dir,
        )

    def verify_candidate_ci(candidate_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
        nonlocal staging_push_attempted
        staging_push_attempted = True
        gh._git_remote(
            ["push", "--force", "origin", f"{candidate_sha}:refs/heads/{staging_branch}"],
            cwd=repo_dir,
        )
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
        )
    finally:
        if staging_push_attempted:
            try:
                gh._git_remote(
                    ["push", "origin", f":refs/heads/{staging_branch}"],
                    cwd=repo_dir,
                    timeout=30,
                )
            except Exception as cleanup_exc:
                print(
                    f"WARNING: failed to delete split CI staging branch {staging_branch}: "
                    f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                    file=sys.stderr,
                )
