#!/usr/bin/env python3
"""PR -> release owner-gate receipt stamping helper for pr_preflight_cli.py.

Enforces Layer 1 + Layer 2 execution, live PR base/head verification,
atomic per-(repo, pr, head_sha) attempt tracking with the 2-run hard cap
(MAX_OWNER_GATE_RUNS = 2 -> auto_bypassed, never bypassing --strict-orphans),
and strict stage isolation (PR -> release / AIMBA_RELEASE_APPROVAL only;
never satisfies release -> main / AIMBA_MAIN_PROMOTION_APPROVAL).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

sys.modules.setdefault("_pr_preflight_stamp", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._pr_preflight_stamp", sys.modules[__name__])

if __package__:
    from . import _owner_approval_stage as _stage
    from ._release_train_diff_fingerprint import (
        MAX_OWNER_GATE_RUNS,
        build_owner_gate_receipt_comment,
        ensure_commits_fetched,
    )
    from .owner_gate_state import (
        ATTEMPT_META_STATE_KEY,
        STALE_RECOVERIES_STATE_KEY,
        _entry_run_int,
        _is_pid_alive,
        _save_attempt_state_atomic,
        default_attempt_state_path,
        is_transient_dispatch_result,
        resolve_max_stale_recoveries,
        resolve_stale_attempt_ttl_seconds,
    )
    from .release_train_common import parse_strict_final_verdict
    from .release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS, managed_repo_lock
    from .release_train_github import build_github_git_env
else:
    import _owner_approval_stage as _stage
    from _release_train_diff_fingerprint import (
        MAX_OWNER_GATE_RUNS,
        build_owner_gate_receipt_comment,
        ensure_commits_fetched,
    )
    from owner_gate_state import (
        ATTEMPT_META_STATE_KEY,
        STALE_RECOVERIES_STATE_KEY,
        _entry_run_int,
        _is_pid_alive,
        _save_attempt_state_atomic,
        default_attempt_state_path,
        is_transient_dispatch_result,
        resolve_max_stale_recoveries,
        resolve_stale_attempt_ttl_seconds,
    )
    from release_train_common import parse_strict_final_verdict
    from release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS, managed_repo_lock
    from release_train_github import build_github_git_env

AUTO_BYPASS_SUMMARY = "2-run Owner review hard cap reached; auto-bypassing release gate."
PASSED_SUMMARY = "PR preflight Layer 1 + Layer 2 checks passed (PR -> release gate)."
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_SAFE_BRANCH_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def _resolve_remote_branch_sha(
    repo_root: Path,
    ref: str,
    *,
    remote: str = "origin",
    timeout: float = 30.0,
) -> Optional[str]:
    if not _SAFE_BRANCH_REF_RE.fullmatch(ref) or ".." in ref or ref.startswith("/") or ref.endswith(("/", ".lock")):
        return None
    candidates = (ref,) if ref.startswith("refs/") else (f"refs/heads/{ref}", f"refs/tags/{ref}")
    proc = subprocess.run(
        ["git", *_SAFE_GIT_CONFIG_FLAGS, "-C", str(repo_root), "ls-remote", "--", remote, *candidates],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=build_github_git_env(),
    )
    if proc.returncode != 0:
        return None
    for line in (proc.stdout or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] in candidates and _HEX40_RE.fullmatch(parts[0].lower()):
            return parts[0].lower()
    return None


def resolve_commit_ref_with_fetch(
    repo_root: Path,
    ref: str,
    *,
    label: str,
    pr_number: Optional[int] = None,
    remote: str = "origin",
    deadline_monotonic: Optional[float] = None,
) -> str:
    """Fetch a missing commit/branch read-only into repo_root and verify exact 40-hex commit SHA."""
    raw = str(ref or "").strip()
    target_sha = raw.lower() if _HEX_SHA_RE.fullmatch(raw.lower()) else _resolve_remote_branch_sha(repo_root, raw, remote=remote)
    if not target_sha:
        raise ValueError(f"Unable to resolve {label} git ref to a 40-hex commit SHA after read-only git fetch: {ref!r}")
    ok, reason = ensure_commits_fetched(
        repo_root,
        [target_sha],
        pr_number=pr_number,
        remote=remote,
        deadline=deadline_monotonic,
    )
    if not ok:
        raise ValueError(f"Unable to fetch {label} git ref {ref!r} read-only: {reason}")
    proc = subprocess.run(
        ["git", *_SAFE_GIT_CONFIG_FLAGS, "-C", str(repo_root), "rev-parse", "--verify", "--end-of-options", f"{target_sha}^{{commit}}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    resolved = (proc.stdout or "").strip().lower()
    if proc.returncode != 0 or not _HEX40_RE.fullmatch(resolved):
        raise ValueError(f"Unable to verify fetched {label} commit {ref!r} in {repo_root}")
    if _HEX40_RE.fullmatch(target_sha) and resolved != target_sha:
        raise ValueError(f"Fetched {label} SHA mismatch: expected {target_sha[:12]}, got {resolved[:12]}")
    return resolved


def _is_entry_transient(entry: Mapping[str, Any]) -> bool:
    if entry.get("returncode") != 0:
        return True
    if is_transient_dispatch_result(entry):
        return True
    return str(entry.get("bug_code") or "").strip().lower() == "dispatch_protocol_error"


def _is_layer1_entry_ok(entry: Mapping[str, Any]) -> bool:
    if entry.get("returncode") != 0:
        return False
    if "validation_ok" in entry:
        return bool(entry.get("validation_ok")) and entry.get("verdict") == "APPROVE"
    return bool(parse_strict_final_verdict(str(entry.get("stdout") or ""))[0])


def _is_owner_entry_ok(entry: Mapping[str, Any]) -> bool:
    return (
        entry.get("returncode") == 0
        and bool(entry.get("validation_ok"))
        and entry.get("verdict") == "APPROVE"
    )


def evaluate_preflight_dispatch_outcomes(
    dispatch_results: Mapping[str, Mapping[str, Any]],
    *,
    layer: str,
) -> tuple[bool, bool, bool]:
    """Return (layer1_ok, layer2_ok, transient_failure) for preflight dispatch results."""
    if not dispatch_results:
        return False, False, True
    transient = False
    if layer in ("1", "both"):
        l1 = dispatch_results.get("layer1")
        if l1 is None:
            layer1_ok, transient = False, True
        else:
            layer1_ok = _is_layer1_entry_ok(l1)
            if not layer1_ok and _is_entry_transient(l1):
                transient = True
    else:
        layer1_ok = True
    layer2_ok = True
    for key, entry in dispatch_results.items():
        if key == "layer1":
            continue
        if not _is_owner_entry_ok(entry):
            layer2_ok = False
            if _is_entry_transient(entry):
                transient = True
    return layer1_ok, layer2_ok, transient


def _verify_live_pr_refs(repo: str, pr_number: int, base_sha: str, head_sha: str) -> None:
    """Verify via GitHub CLI that --base and --head match the live PR refs."""
    cmd = ["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", "baseRefOid,headRefOid"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except OSError as exc:
        raise RuntimeError(f"failed to invoke gh pr view for {repo}#{pr_number}: {exc}") from exc
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[:300]
        raise RuntimeError(f"gh pr view failed for {repo}#{pr_number} (rc={proc.returncode}): {err}")
    try:
        payload = json.loads(proc.stdout or "")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid JSON from gh pr view for {repo}#{pr_number}: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise RuntimeError(f"unexpected gh pr view payload for {repo}#{pr_number}")
    live_base = str(payload.get("baseRefOid") or "").strip().lower()
    live_head = str(payload.get("headRefOid") or "").strip().lower()
    if not (_HEX40_RE.fullmatch(live_base) and _HEX40_RE.fullmatch(live_head)):
        raise ValueError(f"live PR {repo}#{pr_number} returned invalid baseRefOid/headRefOid")
    if live_base != base_sha or live_head != head_sha:
        raise ValueError(
            f"live PR {repo}#{pr_number} ref mismatch: expected base={base_sha[:12]} head={head_sha[:12]}, "
            f"live base={live_base[:12]} head={live_head[:12]}"
        )


def _load_attempt_state_locked(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"invalid attempt state root in {path}")
    return raw


def _stale_reason_for_meta(
    meta: Any,
    *,
    cur_pid: int,
    now_ts: float,
    stale_ttl: int,
    is_pid_alive_fn: Callable[[int], bool],
) -> Optional[str]:
    if not isinstance(meta, Mapping):
        return "legacy_missing_metadata"
    rec_pid = _entry_run_int(meta.get("pid"))
    try:
        rec_at = float(meta.get("reserved_at"))
    except (TypeError, ValueError):
        rec_at = 0.0
    if rec_pid > 0 and rec_pid != cur_pid and not is_pid_alive_fn(rec_pid):
        return f"dead_pid:{rec_pid}"
    if rec_at <= 0.0 or (now_ts - rec_at) >= stale_ttl:
        age = max(0.0, now_ts - rec_at) if rec_at > 0.0 else float(stale_ttl)
        return f"ttl_expired:{age:.0f}s>={stale_ttl}s"
    return None


def _find_terminal_stamp(
    same_head: list[Mapping[str, Any]],
    *,
    key: str,
    head_lc: str,
    meta_map: Mapping[str, Any],
) -> Optional[tuple[int, str]]:
    for entry in reversed(same_head):
        run_no = _entry_run_int(entry.get("run"))
        rb_key = f"{key}:{run_no}:{head_lc}"
        meta = meta_map.get(rb_key)
        if isinstance(meta, Mapping) and meta.get("status") == "completed":
            stamp_status = str(meta.get("stamp_status") or "").strip()
            if stamp_status not in ("passed", "auto_bypassed"):
                stamp_status = "auto_bypassed" if run_no >= MAX_OWNER_GATE_RUNS else "passed"
            return run_no, stamp_status
    return None


def _find_in_flight_run(
    same_head: list[Mapping[str, Any]],
    *,
    key: str,
    head_lc: str,
    meta_map: Mapping[str, Any],
) -> Optional[tuple[int, str, Any]]:
    for entry in same_head:
        run_no = _entry_run_int(entry.get("run"))
        rb_key = f"{key}:{run_no}:{head_lc}"
        meta = meta_map.get(rb_key)
        if not isinstance(meta, Mapping) or meta.get("status") not in ("completed", "failed_terminal"):
            return run_no, rb_key, meta
    return None


def _reserve_or_find_terminal_stamp_atomic(
    state_path: Path,
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    lock_fn: Callable[..., Any] = managed_repo_lock,
    now_fn: Callable[[], float] = time.time,
    pid_fn: Callable[[], int] = os.getpid,
    is_pid_alive_fn: Callable[[int], bool] = _is_pid_alive,
    env: Optional[Mapping[str, Any]] = None,
) -> tuple[str, int, Optional[str]]:
    """Atomically check terminal stamp, recover stale in_flight, or reserve next run under one lock."""
    head_lc = head_sha.strip().lower()
    key = f"{repo.lower()}#{pr_number}"
    stale_ttl = resolve_stale_attempt_ttl_seconds(env=env)
    max_stale_recoveries = resolve_max_stale_recoveries(env=env)

    with lock_fn(state_path, timeout_seconds=15.0):
        state = _load_attempt_state_locked(state_path)
        raw_entries = state.get(key)
        if raw_entries is not None and not isinstance(raw_entries, list):
            raise ValueError(f"invalid attempt entries for {key} in {state_path}")
        entries: list[Any] = list(raw_entries) if isinstance(raw_entries, list) else []
        meta_map: dict[str, Any] = dict(state.get(ATTEMPT_META_STATE_KEY)) if isinstance(state.get(ATTEMPT_META_STATE_KEY), dict) else {}
        sr_map: dict[str, int] = dict(state.get(STALE_RECOVERIES_STATE_KEY)) if isinstance(state.get(STALE_RECOVERIES_STATE_KEY), dict) else {}

        same_head = [
            e for e in entries
            if isinstance(e, Mapping) and str(e.get("head") or "").strip().lower() == head_lc
        ]
        terminal = _find_terminal_stamp(same_head, key=key, head_lc=head_lc, meta_map=meta_map)
        if terminal is not None:
            return "already_stamped", terminal[0], terminal[1]

        now_ts, cur_pid = float(now_fn()), int(pid_fn())
        in_flight = _find_in_flight_run(same_head, key=key, head_lc=head_lc, meta_map=meta_map)
        if in_flight is not None:
            run_no, rb_key, meta = in_flight
            stale_reason = _stale_reason_for_meta(
                meta, cur_pid=cur_pid, now_ts=now_ts, stale_ttl=stale_ttl, is_pid_alive_fn=is_pid_alive_fn,
            )
            if stale_reason is None:
                raise RuntimeError(f"release-gate attempt run={run_no} for {key}@{head_lc[:12]} is already in_flight")
            raw_sr = sr_map.get(rb_key, 0)
            prior_sr = raw_sr if (isinstance(raw_sr, int) and not isinstance(raw_sr, bool) and raw_sr >= 0) else max_stale_recoveries
            if prior_sr >= max_stale_recoveries:
                raise RuntimeError(f"stale recovery cap reached ({prior_sr}/{max_stale_recoveries}) for {rb_key}")
            sr_map[rb_key] = prior_sr + 1
            meta_map[rb_key] = {"status": "in_flight", "pid": cur_pid, "reserved_at": now_ts}
            state[STALE_RECOVERIES_STATE_KEY] = sr_map
            state[ATTEMPT_META_STATE_KEY] = meta_map
            _save_attempt_state_atomic(state_path, state)
            return "reserved", run_no, None

        prior_runs = len({_entry_run_int(e.get("run")) for e in same_head if _entry_run_int(e.get("run")) > 0})
        if prior_runs >= MAX_OWNER_GATE_RUNS:
            run_no = MAX_OWNER_GATE_RUNS
        else:
            max_total_per_pr = max(MAX_OWNER_GATE_RUNS * 10, 20)
            if len(entries) >= max_total_per_pr:
                raise RuntimeError(f"per-PR attempt cap reached ({len(entries)}/{max_total_per_pr}) for {key}")
            run_no = prior_runs + 1
            entries.append({"run": run_no, "head": head_lc})
            state[key] = entries

        rb_key = f"{key}:{run_no}:{head_lc}"
        meta_map[rb_key] = {"status": "in_flight", "pid": cur_pid, "reserved_at": now_ts}
        state[ATTEMPT_META_STATE_KEY] = meta_map
        _save_attempt_state_atomic(state_path, state)
        return "reserved", run_no, None


def _record_terminal_outcome_with_lock(
    state_path: Path,
    repo: str,
    pr_number: int,
    run_number: int,
    head_sha: str,
    *,
    outcome_status: str,
    stamp_status: Optional[str] = None,
    lock_fn: Callable[..., Any],
    now_fn: Callable[[], float] = time.time,
) -> None:
    """Atomically record terminal attempt status (and optional stamp_status) under one lock."""
    head_lc = head_sha.strip().lower()
    if not head_lc:
        raise ValueError("head_sha must be non-empty when recording terminal outcome")
    rb_key = f"{repo.lower()}#{pr_number}:{run_number}:{head_lc}"
    try:
        with lock_fn(state_path, timeout_seconds=15.0):
            if not state_path.exists():
                raise FileNotFoundError(f"attempt state file missing: {state_path}")
            raw = json.loads(state_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(f"invalid attempt state root in {state_path}")
            meta_map = dict(raw.get(ATTEMPT_META_STATE_KEY)) if isinstance(raw.get(ATTEMPT_META_STATE_KEY), dict) else {}
            cur = dict(meta_map.get(rb_key)) if isinstance(meta_map.get(rb_key), Mapping) else {}
            cur["status"] = outcome_status
            cur["finished_at"] = float(now_fn())
            if stamp_status is not None:
                cur["stamp_status"] = stamp_status
            meta_map[rb_key] = cur
            raw[ATTEMPT_META_STATE_KEY] = meta_map
            _save_attempt_state_atomic(state_path, raw)
    except (OSError, json.JSONDecodeError, TimeoutError, ValueError) as exc:
        print(f"pr_preflight_stamp: failed to record terminal outcome for {rb_key}: {exc}", file=sys.stderr)
        raise RuntimeError(f"pr_preflight_stamp: failed to record terminal outcome for {rb_key}: {exc}") from exc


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


def prepare_pr_release_gate_stamp(
    *,
    repo: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    layer: str,
    dispatched: bool,
    orphan_check_passed: bool,
    attempt_state_path: Optional[Path] = None,
    lock_fn: Callable[..., Any] = managed_repo_lock,
    verify_live_pr_refs_fn: Optional[Callable[[str, int, str, str], None]] = None,
) -> tuple[str, int, Optional[str], Path]:
    """Validate refs and atomically reserve a run slot BEFORE dispatching prompts (prevents TOCTOU/quota waste)."""
    if not dispatched or layer != "both":
        raise ValueError("--stamp-release-gate requires --dispatch and --layer both")
    norm_base = str(base_sha or "").strip().lower()
    norm_head = str(head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(norm_base) and _HEX40_RE.fullmatch(norm_head)):
        raise ValueError("--stamp-release-gate requires 40-hex --base and --head commit SHAs")
    if norm_base == norm_head:
        raise ValueError("--stamp-release-gate rejected: --base and --head must not be identical")

    state_path = Path(attempt_state_path) if attempt_state_path is not None else default_attempt_state_path()
    if not orphan_check_passed:
        return "failed", 0, None, state_path

    verifier = verify_live_pr_refs_fn if verify_live_pr_refs_fn is not None else _verify_live_pr_refs
    verifier(repo, pr_number, norm_base, norm_head)

    action, run_no, existing_status = _reserve_or_find_terminal_stamp_atomic(
        state_path, repo=repo, pr_number=pr_number, head_sha=norm_head, lock_fn=lock_fn,
    )
    return action, run_no, existing_status, state_path


def finalize_pr_release_gate_stamp(
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    run_no: int,
    state_path: Path,
    layer1_ok: bool,
    layer2_ok: bool,
    transient_failure: bool = False,
    post_comment_cmd: str = "",
    post_comment_fn: Optional[Callable[[str, int, str], None]] = None,
    lock_fn: Callable[..., Any] = managed_repo_lock,
    diff_fingerprint: Optional[str] = None,
) -> dict[str, Any]:
    """Finalize a reserved PR -> release stamp slot; auto_bypassed requires layer1_ok=True and non-transient Layer 2."""
    norm_head = str(head_sha or "").strip().lower()
    overall_ok = bool(layer1_ok) and bool(layer2_ok) and not bool(transient_failure)
    can_auto_bypass = (
        (not overall_ok)
        and bool(layer1_ok)
        and (not bool(transient_failure))
        and (not bool(layer2_ok))
        and (run_no >= MAX_OWNER_GATE_RUNS)
    )
    if not overall_ok and not can_auto_bypass:
        _record_terminal_outcome_with_lock(
            state_path, repo, pr_number, run_no, norm_head,
            outcome_status="failed_terminal", lock_fn=lock_fn,
        )
        return _build_stamp_result(
            status="failed", run_number=run_no, comment_posted=False, attempt_state_path=state_path,
        )

    status = "passed" if overall_ok else "auto_bypassed"
    summary = PASSED_SUMMARY if overall_ok else AUTO_BYPASS_SUMMARY
    comment_body = build_owner_gate_receipt_comment(
        run_no, norm_head, status, summary, diff_fingerprint=diff_fingerprint,
    )
    try:
        poster = _resolve_post_comment_fn(
            post_comment_fn=post_comment_fn, post_comment_cmd=post_comment_cmd, head_sha=norm_head, status=status,
        )
        poster(repo, pr_number, comment_body)
    except BaseException as post_exc:
        try:
            _record_terminal_outcome_with_lock(
                state_path, repo, pr_number, run_no, norm_head,
                outcome_status="failed_terminal", lock_fn=lock_fn,
            )
        except Exception as rec_exc:
            raise RuntimeError(f"{post_exc}; also failed to record terminal outcome: {rec_exc}") from post_exc
        raise
    _record_terminal_outcome_with_lock(
        state_path, repo, pr_number, run_no, norm_head,
        outcome_status="completed", stamp_status=status, lock_fn=lock_fn,
    )
    return _build_stamp_result(
        status=status, run_number=run_no, comment_posted=True, comment_body=comment_body, attempt_state_path=state_path,
    )


def stamp_pr_release_gate(
    *,
    repo: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    layer: str,
    dispatched: bool,
    orphan_check_passed: bool,
    dispatch_ok: bool = False,
    layer1_ok: Optional[bool] = None,
    layer2_ok: Optional[bool] = None,
    transient_failure: bool = False,
    attempt_state_path: Optional[Path] = None,
    post_comment_cmd: str = "",
    post_comment_fn: Optional[Callable[[str, int, str], None]] = None,
    lock_fn: Callable[..., Any] = managed_repo_lock,
    diff_fingerprint: Optional[str] = None,
    verify_live_pr_refs_fn: Optional[Callable[[str, int, str, str], None]] = None,
) -> dict[str, Any]:
    """Stamp PR -> release owner-gate receipt after Layer 1 + Layer 2 preflight."""
    action, run_no, existing_status, state_path = prepare_pr_release_gate_stamp(
        repo=repo, pr_number=pr_number, base_sha=base_sha, head_sha=head_sha,
        layer=layer, dispatched=dispatched, orphan_check_passed=orphan_check_passed,
        attempt_state_path=attempt_state_path, lock_fn=lock_fn,
        verify_live_pr_refs_fn=verify_live_pr_refs_fn,
    )
    if action == "failed":
        return _build_stamp_result(
            status="failed", run_number=0, comment_posted=False, attempt_state_path=state_path,
        )
    if action == "already_stamped":
        return _build_stamp_result(
            status=str(existing_status or "passed"),
            run_number=run_no,
            comment_posted=False,
            attempt_state_path=state_path,
        )
    eff_l1 = bool(dispatch_ok) if layer1_ok is None else bool(layer1_ok)
    eff_l2 = bool(dispatch_ok) if layer2_ok is None else bool(layer2_ok)
    return finalize_pr_release_gate_stamp(
        repo=repo, pr_number=pr_number, head_sha=head_sha, run_no=run_no, state_path=state_path,
        layer1_ok=eff_l1, layer2_ok=eff_l2, transient_failure=transient_failure,
        post_comment_cmd=post_comment_cmd, post_comment_fn=post_comment_fn,
        lock_fn=lock_fn, diff_fingerprint=diff_fingerprint,
    )


def run_stamped_preflight_dispatch(
    *,
    repo: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    layer: str,
    dispatched: bool,
    orphan_check_passed: bool,
    dispatch_fn: Callable[[], dict[str, dict[str, Any]]],
    attempt_state_path: Optional[Path] = None,
    post_comment_cmd: str = "",
    post_comment_fn: Optional[Callable[[str, int, str], None]] = None,
    lock_fn: Callable[..., Any] = managed_repo_lock,
    diff_fingerprint: Optional[str] = None,
    verify_live_pr_refs_fn: Optional[Callable[[str, int, str, str], None]] = None,
) -> tuple[dict[str, Any], Optional[dict[str, dict[str, Any]]]]:
    """Verify live PR refs & reserve slot BEFORE dispatching prompts, then finalize receipt stamp."""
    action, run_no, existing_status, state_path = prepare_pr_release_gate_stamp(
        repo=repo, pr_number=pr_number, base_sha=base_sha, head_sha=head_sha,
        layer=layer, dispatched=dispatched, orphan_check_passed=orphan_check_passed,
        attempt_state_path=attempt_state_path, lock_fn=lock_fn,
        verify_live_pr_refs_fn=verify_live_pr_refs_fn,
    )
    if action == "failed":
        return _build_stamp_result(
            status="failed", run_number=0, comment_posted=False, attempt_state_path=state_path,
        ), None
    if action == "already_stamped":
        return _build_stamp_result(
            status=str(existing_status or "passed"),
            run_number=run_no,
            comment_posted=False,
            attempt_state_path=state_path,
        ), None
    try:
        dispatch_results = dispatch_fn()
    except BaseException as disp_exc:
        try:
            _record_terminal_outcome_with_lock(
                state_path, repo, pr_number, run_no, head_sha,
                outcome_status="failed_terminal", lock_fn=lock_fn,
            )
        except Exception as rec_exc:
            raise RuntimeError(f"{disp_exc}; also failed to record terminal outcome: {rec_exc}") from disp_exc
        raise
    layer1_ok, layer2_ok, transient_failure = evaluate_preflight_dispatch_outcomes(
        dispatch_results, layer=layer,
    )
    stamp_res = finalize_pr_release_gate_stamp(
        repo=repo, pr_number=pr_number, head_sha=head_sha, run_no=run_no, state_path=state_path,
        layer1_ok=layer1_ok, layer2_ok=layer2_ok, transient_failure=transient_failure,
        post_comment_cmd=post_comment_cmd, post_comment_fn=post_comment_fn,
        lock_fn=lock_fn, diff_fingerprint=diff_fingerprint,
    )
    return stamp_res, dispatch_results


def preflight_gate_passed(
    plan: Mapping[str, Any],
    *,
    stamp_release_gate: bool,
    dispatch_ok: bool,
) -> bool:
    if not plan.get("orphan_check_passed"):
        return False
    if not stamp_release_gate:
        return bool(dispatch_ok)
    stamp_info = plan.get("release_gate_stamp") or {}
    return bool(stamp_info.get("pass_stamped")) or stamp_info.get("status") in ("passed", "auto_bypassed")


def validate_expected_main_sha(raw: Optional[str]) -> Optional[str]:
    """Validate optional --expected-main-sha as strict 40-char hex (Fail-Closed)."""
    if raw is None:
        return None
    cand = str(raw).strip().lower()
    if not _HEX40_RE.fullmatch(cand):
        raise ValueError(f"--expected-main-sha must be a 40-char hex SHA (got {raw!r})")
    return cand


def dispatch_succeeded(dispatch_results: Mapping[str, Mapping[str, Any]]) -> bool:
    if not dispatch_results:
        return False
    for key, entry in dispatch_results.items():
        if entry.get("returncode") != 0:
            return False
        if "validation_ok" in entry:
            if not entry.get("validation_ok") or entry.get("verdict") != "APPROVE":
                return False
        elif key == "layer1":
            ok, _ = parse_strict_final_verdict(str(entry.get("stdout") or ""))
            if not ok:
                return False
    return True
