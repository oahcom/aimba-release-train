#!/usr/bin/env python3
"""Single-PR immediate trigger entrypoint for AIMBA Owner Gate (Issue #429).

Invoked by vm43-ops's OIDC-authenticated HTTP trigger endpoint (`/v1/owner-gate/trigger`)
with a narrow `(repo, pr_number, head_sha)` tuple. Enforces per-(repo, pr, head_sha)
non-blocking flock idempotency and delegates directly to `evaluate_pr_owner_gate`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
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
from scripts.ci.release_train_locking import OWNER_GATE_TRIGGER_LOCK_DIR_ENV, default_owner_gate_lock_dir, owner_gate_pr_lock_path, resolve_optional_repo_profile, resolve_repo_trusted_logins, try_acquire_owner_gate_pr_lock

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_LOCK_DIR_ENV = OWNER_GATE_TRIGGER_LOCK_DIR_ENV
_SELF_REPO_SLUG = "oahcom/aimba-release-train"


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
    return owner_gate_pr_lock_path(repo, pr_number, head_sha, lock_dir=lock_dir)


def _validate_runtime_dispatch_args(repo: str, repo_root: Path | None, eval_cmd: str, *, using_default_review: bool) -> Path:
    if not using_default_review:
        return repo_root if repo_root is not None else Path(_REPO_ROOT)
    if not (eval_cmd or "").strip():
        raise ValueError("eval_cmd must be explicitly configured when using default owner review runner")
    if repo_root is None or not str(repo_root).strip():
        raise ValueError("repo_root must be explicitly configured when using default owner review runner")
    resolved_root = Path(repo_root).resolve()
    if not resolved_root.is_dir():
        raise ValueError(f"repo_root does not exist or is not a directory: {repo_root}")
    if not (resolved_root / ".git").exists():
        raise ValueError(f"repo_root is not a valid git repository: {repo_root}")
    if repo.strip().lower() != _SELF_REPO_SLUG and (resolved_root == Path(_REPO_ROOT).resolve() or (resolved_root / "scripts" / "ci" / "trigger_single_pr_owner_gate.py").is_file()):
        raise ValueError(f"repo_root {repo_root} points to aimba-release-train scripts repo instead of target repo {repo}")
    return resolved_root


def trigger_single_pr_owner_gate(
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    repo_root: Path | None = None,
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
    eff_repo_root = _validate_runtime_dispatch_args(clean_repo, repo_root, eval_cmd, using_default_review=(run_owner_review_fn is _default_run_owner_review))
    eff_attempt_path = attempt_state_path if attempt_state_path is not None else default_attempt_state_path()
    eff_lock_dir = default_owner_gate_lock_dir(lock_dir, attempt_state_path=eff_attempt_path)

    with try_acquire_owner_gate_pr_lock(clean_repo, clean_pr, clean_sha, lock_dir=eff_lock_dir, attempt_state_path=eff_attempt_path) as acquired:
        if not acquired:
            return {"repo": clean_repo, "pr_number": clean_pr, "head_sha": clean_sha, "status": "in_progress", "deduped": True}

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
        action: PRGateAction = evaluate_pr_owner_gate(
            clean_repo,
            pr,
            comments=comments,
            trusted_logins=trusted,
            eval_cmd=eval_cmd,
            repo_root=eff_repo_root,
            attempt_state_path=eff_attempt_path,
            run_owner_review_fn=run_owner_review_fn,
            post_comment_fn=post_comment_fn,
            rerun_pr_gate_fn=rerun_pr_gate_fn,
            remove_retry_label_fn=remove_retry_label_fn,
            session_db=session_db,
            lock_dir=eff_lock_dir,
            _lock_held=True,
        )
        return {
            "repo": clean_repo,
            "pr_number": clean_pr,
            "head_sha": clean_sha,
            "status": "evaluated",
            "deduped": False,
            "action": asdict(action),
        }


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Immediate single-PR AIMBA Owner Gate trigger.")
    parser.add_argument("--repo", required=True, help="GitHub repository (owner/name)")
    parser.add_argument("--pr", required=True, type=int, help="Pull request number")
    parser.add_argument("--head-sha", required=True, help="40-hex PR head commit SHA")
    parser.add_argument("--repo-root", default=os.environ.get("AIMBA_TARGET_REPO_ROOT", ""), help="Local Git repository checkout for target repo diff/fingerprint")
    parser.add_argument("--eval-cmd", default="", help="ChatGPT/Gemini eval dispatch command")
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
            repo_root=Path(args.repo_root) if args.repo_root else None,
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
