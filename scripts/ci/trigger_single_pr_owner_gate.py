#!/usr/bin/env python3
"""Single-PR immediate trigger entrypoint for AIMBA Owner Gate (Issue #429).

Invoked by vm43-ops's OIDC-authenticated HTTP trigger endpoint (`/v1/owner-gate/trigger`)
with a narrow `(repo, pr_number, head_sha)` tuple. Enforces per-(repo, pr, head_sha)
non-blocking flock idempotency and delegates directly to `evaluate_pr_owner_gate`.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci.owner_gate_state import (
    OwnerReviewOutcome,
    PRGateAction,
    default_attempt_state_path,
    is_eligible_release_pr,
)
from scripts.ci.pr_owner_gate import (
    _default_get_pr_comments,
    _default_post_pr_comment,
    _default_remove_retry_label,
    _default_rerun_failed_pr_gate,
    _default_run_owner_review,
    evaluate_pr_owner_gate,
)
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.release_train_locking import resolve_optional_repo_profile, resolve_repo_trusted_logins

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_LOCK_DIR_ENV = "AIMBA_OWNER_GATE_TRIGGER_LOCK_DIR"


def _validate_trigger_inputs(repo: str, pr_number: int, head_sha: str) -> tuple[str, int, str]:
    clean_repo = (repo or "").strip()
    if not _REPO_RE.fullmatch(clean_repo):
        raise ValueError(f"Invalid repo: {repo!r}")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError(f"Invalid pr_number: {pr_number!r}")
    clean_sha = (head_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        raise ValueError(f"Invalid 40-hex head_sha: {head_sha!r}")
    return clean_repo, pr_number, clean_sha


def _default_fetch_single_pr(repo: str, pr_number: int) -> dict[str, Any]:
    fields = (
        "number,title,url,state,isDraft,baseRefName,baseRefOid,"
        "headRefName,headRefOid,isCrossRepository,author,labels,mergeable,mergeStateStatus"
    )
    proc = subprocess.run(
        ["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", fields],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env=build_github_git_env(),
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()[:300]
        raise RuntimeError(f"gh pr view failed for {repo}#{pr_number}: {err}")
    data = json.loads(proc.stdout)
    if not isinstance(data, dict):
        raise RuntimeError(f"Unexpected gh pr view JSON for {repo}#{pr_number}")
    return data


def _lock_path_for(lock_dir: Path, repo: str, pr_number: int, head_sha: str) -> Path:
    digest = hashlib.sha256(f"{repo.lower()}#{pr_number}@{head_sha.lower()}".encode("utf-8")).hexdigest()[:24]
    return lock_dir / f"owner_gate_{pr_number}_{digest}.lock"


def trigger_single_pr_owner_gate(
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    repo_root: Path = Path(_REPO_ROOT),
    eval_cmd: str = "",
    attempt_state_path: Path | None = None,
    session_db: Path | str | None = None,
    lock_dir: Path | str | None = None,
    trusted_logins: Sequence[str] | None = None,
    fetch_pr_fn: Callable[[str, int], Mapping[str, Any]] = _default_fetch_single_pr,
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
) -> dict[str, Any]:
    """Execute immediate single-PR Owner Gate evaluation with per-(repo, pr, head_sha) flock."""
    clean_repo, clean_pr, clean_sha = _validate_trigger_inputs(repo, pr_number, head_sha)
    eff_lock_dir = Path(
        lock_dir
        if lock_dir is not None
        else (os.environ.get(DEFAULT_LOCK_DIR_ENV) or str(Path(tempfile.gettempdir()) / "aimba-owner-gate-locks"))
    )
    eff_lock_dir.mkdir(parents=True, exist_ok=True)
    lock_file = _lock_path_for(eff_lock_dir, clean_repo, clean_pr, clean_sha)

    fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {
                "repo": clean_repo,
                "pr_number": clean_pr,
                "head_sha": clean_sha,
                "status": "in_progress",
                "deduped": True,
            }

        pr = dict(fetch_pr_fn(clean_repo, clean_pr))
        pr_state = str(pr.get("state") or "").strip().upper()
        if pr_state != "OPEN":
            return {
                "repo": clean_repo,
                "pr_number": clean_pr,
                "head_sha": clean_sha,
                "status": "skipped_not_open",
                "pr_state": pr_state,
                "deduped": False,
            }

        live_head = str(pr.get("headRefOid") or "").strip().lower()
        if live_head != clean_sha:
            return {
                "repo": clean_repo,
                "pr_number": clean_pr,
                "head_sha": clean_sha,
                "live_head_sha": live_head,
                "status": "stale_head",
                "deduped": False,
            }

        prof = resolve_optional_repo_profile(clean_repo)
        trusted = resolve_repo_trusted_logins(clean_repo, trusted_logins, profile=prof)
        if not is_eligible_release_pr(pr, active_release_branch=None, trusted_logins=trusted):
            return {
                "repo": clean_repo,
                "pr_number": clean_pr,
                "head_sha": clean_sha,
                "status": "ineligible_pr",
                "deduped": False,
            }

        comments = list(get_comments_fn(clean_repo, clean_pr))
        eff_attempt_path = attempt_state_path if attempt_state_path is not None else default_attempt_state_path()
        action: PRGateAction = evaluate_pr_owner_gate(
            clean_repo,
            pr,
            comments=comments,
            trusted_logins=trusted,
            eval_cmd=eval_cmd,
            repo_root=repo_root,
            attempt_state_path=eff_attempt_path,
            run_owner_review_fn=run_owner_review_fn,
            post_comment_fn=post_comment_fn,
            rerun_pr_gate_fn=rerun_pr_gate_fn,
            remove_retry_label_fn=remove_retry_label_fn,
            session_db=session_db,
        )
        return {
            "repo": clean_repo,
            "pr_number": clean_pr,
            "head_sha": clean_sha,
            "status": "evaluated",
            "deduped": False,
            "action": asdict(action),
        }
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Immediate single-PR AIMBA Owner Gate trigger.")
    parser.add_argument("--repo", required=True, help="GitHub repository (owner/name)")
    parser.add_argument("--pr", required=True, type=int, help="Pull request number")
    parser.add_argument("--head-sha", required=True, help="40-hex PR head commit SHA")
    parser.add_argument("--repo-root", default=_REPO_ROOT, help="Local Git repository checkout for diff/fingerprint")
    parser.add_argument("--eval-cmd", default="", help="Optional ChatGPT eval dispatch command")
    parser.add_argument("--attempt-state-path", default="", help="Optional attempt state JSON file path")
    parser.add_argument("--session-db", default="", help="Optional so-mcp SQLite DB path")
    parser.add_argument("--lock-dir", default="", help="Directory for per-PR flock files")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        result = trigger_single_pr_owner_gate(
            repo=args.repo,
            pr_number=args.pr,
            head_sha=args.head_sha,
            repo_root=Path(args.repo_root),
            eval_cmd=args.eval_cmd,
            attempt_state_path=Path(args.attempt_state_path) if args.attempt_state_path else None,
            session_db=Path(args.session_db) if args.session_db else None,
            lock_dir=Path(args.lock_dir) if args.lock_dir else None,
        )
    except Exception as exc:
        print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
