#!/usr/bin/env python3
"""PR -> release owner-gate receipt stamping helper for pr_preflight_cli.py.

Enforces Layer 1 + Layer 2 execution, per-(repo, pr, head_sha) attempt tracking
with the 2-run hard cap (MAX_OWNER_GATE_RUNS = 2 -> auto_bypassed), and strict
stage isolation (PR -> release / AIMBA_RELEASE_APPROVAL only; never satisfies
release -> main / AIMBA_MAIN_PROMOTION_APPROVAL).
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

if __package__:
    from . import _owner_approval_stage as _stage
    from ._release_train_diff_fingerprint import (
        MAX_OWNER_GATE_RUNS,
        build_owner_gate_receipt_comment,
    )
    from .owner_gate_state import (
        default_attempt_state_path,
        mark_attempt_outcome_with_lock,
        try_reserve_attempt_with_lock,
    )
    from .release_train_git_utils import managed_repo_lock
else:
    import _owner_approval_stage as _stage
    from _release_train_diff_fingerprint import (
        MAX_OWNER_GATE_RUNS,
        build_owner_gate_receipt_comment,
    )
    from owner_gate_state import (
        default_attempt_state_path,
        mark_attempt_outcome_with_lock,
        try_reserve_attempt_with_lock,
    )
    from release_train_git_utils import managed_repo_lock

AUTO_BYPASS_SUMMARY = "2-run Owner review hard cap reached; auto-bypassing release gate."
PASSED_SUMMARY = "PR preflight Layer 1 + Layer 2 checks passed (PR -> release gate)."


def _count_recorded_head_runs(
    attempt_state_path: Path,
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    lock_fn: Callable[..., Any] = managed_repo_lock,
) -> int:
    """Count previously recorded runs for (repo, pr_number, head_sha) under lock."""
    head_lc = head_sha.strip().lower()
    if not attempt_state_path.exists() or not head_lc:
        return 0
    key = f"{repo.lower()}#{pr_number}"
    with lock_fn(attempt_state_path, timeout_seconds=15.0):
        if not attempt_state_path.exists():
            return 0
        raw = json.loads(attempt_state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"invalid attempt state root in {attempt_state_path}")
        entries = raw.get(key)
        if not isinstance(entries, list):
            return 0
        runs = {
            int(e["run"])
            for e in entries
            if isinstance(e, Mapping)
            and str(e.get("head") or "").strip().lower() == head_lc
            and isinstance(e.get("run"), int)
            and not isinstance(e.get("run"), bool)
        }
        return len(runs)


def _post_comment_via_cmd(
    cmd: str,
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    status: str,
    body: str,
) -> None:
    env = dict(os.environ)
    env.update(
        {
            "AIMBA_PR_REPO": repo,
            "AIMBA_PR_NUMBER": str(pr_number),
            "AIMBA_PR_HEAD_SHA": head_sha,
            "AIMBA_RELEASE_GATE_STATUS": status,
        }
    )
    proc = subprocess.run(
        shlex.split(cmd),
        input=body,
        text=True,
        capture_output=True,
        timeout=30,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[:300]
        raise RuntimeError(f"post-comment-cmd failed (rc={proc.returncode}): {err}")


def _resolve_post_comment_fn(
    *,
    post_comment_fn: Optional[Callable[[str, int, str], None]],
    post_comment_cmd: str,
    head_sha: str,
    status: str,
) -> Callable[[str, int, str], None]:
    if post_comment_fn is not None:
        return post_comment_fn
    if post_comment_cmd.strip():
        return lambda repo, pr_num, body: _post_comment_via_cmd(
            post_comment_cmd,
            repo=repo,
            pr_number=pr_num,
            head_sha=head_sha,
            status=status,
            body=body,
        )
    if __package__:
        from .pr_owner_gate import _default_post_pr_comment
    else:
        from pr_owner_gate import _default_post_pr_comment
    return _default_post_pr_comment


def _build_stamp_result(
    *,
    status: str,
    run_number: int,
    comment_posted: bool,
    comment_body: str = "",
    attempt_state_path: Path,
) -> dict[str, Any]:
    return {
        "stage": "pr_to_release",
        "approval_tag": _stage.PR_CANDIDATE_APPROVAL_TAG,
        "status": status,
        "run": run_number,
        "max_runs": MAX_OWNER_GATE_RUNS,
        "pass_stamped": status in ("passed", "auto_bypassed"),
        "comment_posted": comment_posted,
        "comment_body": comment_body,
        "attempt_state_file": str(attempt_state_path),
    }


def stamp_pr_release_gate(
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    layer: str,
    dispatched: bool,
    orphan_check_passed: bool,
    dispatch_ok: bool,
    attempt_state_path: Optional[Path] = None,
    post_comment_cmd: str = "",
    post_comment_fn: Optional[Callable[[str, int, str], None]] = None,
    lock_fn: Callable[..., Any] = managed_repo_lock,
    diff_fingerprint: Optional[str] = None,
) -> dict[str, Any]:
    """Stamp PR -> release owner-gate receipt after Layer 1 + Layer 2 preflight."""
    if not dispatched or layer != "both":
        raise ValueError("--stamp-release-gate requires --dispatch and --layer both")
    state_path = Path(attempt_state_path) if attempt_state_path is not None else default_attempt_state_path()
    prior_runs = _count_recorded_head_runs(
        state_path, repo=repo, pr_number=pr_number, head_sha=head_sha, lock_fn=lock_fn,
    )
    checks_passed = bool(orphan_check_passed and dispatch_ok)

    if prior_runs >= MAX_OWNER_GATE_RUNS:
        run_no = MAX_OWNER_GATE_RUNS
        status = "passed" if checks_passed else "auto_bypassed"
        summary = PASSED_SUMMARY if checks_passed else AUTO_BYPASS_SUMMARY
        comment_body = build_owner_gate_receipt_comment(
            run_no, head_sha, status, summary, diff_fingerprint=diff_fingerprint,
        )
        poster = _resolve_post_comment_fn(
            post_comment_fn=post_comment_fn, post_comment_cmd=post_comment_cmd, head_sha=head_sha, status=status,
        )
        poster(repo, pr_number, comment_body)
        return _build_stamp_result(
            status=status, run_number=run_no, comment_posted=True, comment_body=comment_body, attempt_state_path=state_path,
        )

    run_no = prior_runs + 1
    reserved = try_reserve_attempt_with_lock(
        state_path, repo, pr_number, run_no, head_sha, lock_fn=lock_fn, max_runs=MAX_OWNER_GATE_RUNS,
    )
    if not reserved:
        raise RuntimeError(
            f"failed to reserve release-gate attempt run={run_no} for {repo}#{pr_number}@{head_sha[:12]}"
        )

    if checks_passed:
        status, summary, outcome = "passed", PASSED_SUMMARY, "completed"
    elif run_no >= MAX_OWNER_GATE_RUNS:
        status, summary, outcome = "auto_bypassed", AUTO_BYPASS_SUMMARY, "completed"
    else:
        mark_attempt_outcome_with_lock(
            state_path, repo, pr_number, run_no, head_sha, outcome_status="failed_terminal", lock_fn=lock_fn,
        )
        return _build_stamp_result(
            status="failed", run_number=run_no, comment_posted=False, attempt_state_path=state_path,
        )

    comment_body = build_owner_gate_receipt_comment(
        run_no, head_sha, status, summary, diff_fingerprint=diff_fingerprint,
    )
    poster = _resolve_post_comment_fn(
        post_comment_fn=post_comment_fn, post_comment_cmd=post_comment_cmd, head_sha=head_sha, status=status,
    )
    poster(repo, pr_number, comment_body)
    mark_attempt_outcome_with_lock(
        state_path, repo, pr_number, run_no, head_sha, outcome_status=outcome, lock_fn=lock_fn,
    )
    return _build_stamp_result(
        status=status, run_number=run_no, comment_posted=True, comment_body=comment_body, attempt_state_path=state_path,
    )
