"""Real-Git regression tests for Issue #34: PR-level Owner REJECT isolation and safe replay."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import release_approval as ra
from release_train_integration_evidence import _patch_id
from release_train_owner_rejection import (
    ReplayConflictError,
    isolate_and_replay_remaining_prs,
    format_integrated_pr_rejection_comment,
    notify_rejected_integrated_prs,
    parse_rejection_scope,
)
from release_train_promotion_entry import run_decoupled_promotion_with_owner_gate
from release_train_promotion_split import PromotionCandidate, _resolve_candidate_commit_shas, promote_decoupled_batch
from release_train_selection import CandidatePR


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


class _LocalRemoteGH:
    """Minimal real-Git client backed by a local bare origin repository."""

    def __init__(self, *, fail_comment_prs: Sequence[int] = ()) -> None:
        self.comments: List[Tuple[int, str]] = []
        self.ejected_calls: List[Tuple[int, str]] = []
        self.fail_comment_prs = set(fail_comment_prs)

    def _run(self, args: Sequence[str], *, cwd: str | None = None, timeout: int = 120) -> str:
        if list(args) == ["gh", "api", "rate_limit"]:
            return json.dumps({"resources": {"core": {"remaining": 5000, "reset": 0}}})
        proc = subprocess.run(
            list(args),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True,
        )
        return proc.stdout

    def _git_remote(self, git_args: Sequence[str], *, cwd: str | None = None, timeout: int = 120) -> str:
        return self._run(["git", *git_args], cwd=cwd, timeout=timeout)

    def comment_pr(self, pr_number: int, body: str) -> None:
        if pr_number in self.fail_comment_prs:
            raise RuntimeError(f"transient 502 commenting on PR #{pr_number}")
        self.comments.append((pr_number, body))

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected_calls.append((pr_number, reason))

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []


def _init_real_git_fixture(root: Path, today_branch: str) -> Tuple[Path, Path, str]:
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "Release Train Test")
    _git(work, "config", "user.email", "rt-test@example.com")
    _git(work, "checkout", "-B", "main")
    (work / "base.txt").write_text("base\n", encoding="utf-8")
    _git(work, "add", "base.txt")
    _git(work, "commit", "-m", "chore: initial base")
    main_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "-u", "origin", "main")
    _git(work, "checkout", "-B", today_branch, main_sha)
    _git(work, "push", "-u", "origin", today_branch)
    return bare, work, main_sha


def _make_integrated_pr(
    work: Path,
    *,
    today_branch: str,
    pr_number: int,
    filename: str,
    content: str,
    append: bool = False,
) -> Tuple[str, PromotionCandidate, CandidatePR]:
    _git(work, "checkout", today_branch)
    target = work / filename
    if append and target.exists():
        target.write_text(target.read_text(encoding="utf-8") + content, encoding="utf-8")
    else:
        target.write_text(content, encoding="utf-8")
    _git(work, "add", filename)
    _git(work, "commit", "-m", f"feat: integrated PR #{pr_number}")
    commit_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", today_branch)
    _git(work, "push", "origin", f"{commit_sha}:refs/pull/{pr_number}/head")
    comment_body = (
        '<!-- aimba-review-evidence: '
        + json.dumps({"head_sha": commit_sha, "worker_session": f"worker-{pr_number}"})
        + " -->"
    )
    promo_cand = PromotionCandidate(
        sha=commit_sha,
        pr_number=pr_number,
        head_sha=commit_sha,
        comments=(comment_body,),
        subject=f"feat: integrated PR #{pr_number}",
        is_open_pr=False,
    )
    sel_cand = CandidatePR(
        number=pr_number,
        title=f"feat: integrated PR #{pr_number}",
        head_sha=commit_sha,
        created_at="2026-12-09T00:00:00Z",
        is_draft=False,
        labels=[],
        comments=[comment_body],
    )
    return commit_sha, promo_cand, sel_cand

