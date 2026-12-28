"""Single-PR squash release mode driven by RepoProfile (Fail-Closed)."""
from __future__ import annotations

import dataclasses
import contextlib
import fcntl
import inspect
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_MOD = sys.modules[__name__]
for _k in ("release_train_single_pr", "scripts.ci.release_train_single_pr"):
    sys.modules.setdefault(_k, _MOD)

from _single_pr_owner_gate import (
    check_deploy_cycle_budget,
    check_profile_allows_auto_squash,
    check_single_pr_files_gates as _check_pr_files_gates,
    emit_deploy_deferred_health,
    pending_deploy_path_for,
    resolve_min_deploy_budget_seconds,
    try_recover_pending_deploy,
    verify_single_pr_owner_gate_receipt,
    write_pending_deploy_marker,
)
from owner_gate_state import verify_trusted_p0_hotfix_actor
from release_train_check_runs import check_run_recency_key
from release_train_evidence import (
    DEFAULT_SESSION_DB, EVIDENCE_SCHEMA_V2,
    make_sqlite_session_verifier, parse_strict_final_verdict, verify_review_evidence,
)
from release_train_receipt_ledger import (
    PR_REVIEW_RECEIPTS_TABLE,
    _check_receipts_trust_boundary,
    open_readonly_sqlite,
    receipts_db_path_for,
    verify_gemini_pr_review_receipt,
)
from release_train_github import GitHubCLI
from release_train_locking import (
    _open_lock_file,
    _reconcile_main_with_profile,
    _write_lock_metadata,
    resolve_repo_trusted_logins,
)
from release_train_selection import BLOCKING_LABELS, sort_prs_with_p0_hotfix
from release_train_signal_guard import (
    RunCancelledError,
    ShutdownSignalGuard,
    current_invocation_id,
    get_active_signal_guard,
    resolve_scripts_sha as _signal_resolve_scripts_sha,
)
from repo_profile import (
    DEFAULT_REPO_PROFILES_DIR,
    FORBIDDEN_AUTO_MERGE_REPOS,
    RepoProfileError,
    get_repo_profile,
    validate_single_pr_squash_profile,
)

_HEX40 = re.compile(r"^[0-9a-fA-F]{40}$")
_BLK_LBL = frozenset(lb.strip().lower() for lb in BLOCKING_LABELS)
_MERGEABLE_POLL_MAX_RETRIES = 3
_MERGEABLE_POLL_INTERVAL_SECONDS = 2.0
_MERGEABLE_POLL_BUDGET_SECONDS = 20.0
_BEHIND_UPDATE_TTL_SECONDS = 600.0
_BEHIND_UPDATE_SENT: Dict[tuple[str, str, int, str], float] = {}


@dataclass(frozen=True)
class _Cand:
    number: int
    head_sha: str
    created_at: str
    base_ref: str
    is_draft: bool
    labels: frozenset[str]
    mergeable: Any
    mergeable_state: str
    base_sha: str = ""


def _flatten(raw: Any) -> list[dict[str, Any]]:
    data = json.loads(raw or "[]")
    if not isinstance(data, list):
        raise ValueError(f"Expected list, got {type(data).__name__}")
    return [
        item
        for entry in data
        for item in (entry if isinstance(entry, list) else [entry])
        if isinstance(item, dict)
    ]


def _norm(raw: Mapping[str, Any]) -> Optional[_Cand]:
    num = raw.get("number")
    if isinstance(num, bool) or not isinstance(num, int) or num <= 0:
        return None
    base = raw.get("base") if isinstance(raw.get("base"), Mapping) else {}
    head = raw.get("head") if isinstance(raw.get("head"), Mapping) else {}
    labels = frozenset(
        name
        for lb in (raw.get("labels") or ())
        if (name := str(lb.get("name") if isinstance(lb, Mapping) else lb).strip().lower())
    )
    return _Cand(
        number=num,
        head_sha=str(head.get("sha") or raw.get("headRefOid") or "").strip().lower(),
        created_at=str(raw.get("created_at") or raw.get("createdAt") or "").strip(),
        base_ref=str(base.get("ref") or raw.get("baseRefName") or "").strip(),
        is_draft=bool(raw.get("draft") or raw.get("isDraft")),
        labels=labels,
        mergeable=raw.get("mergeable"),
        mergeable_state=str(raw.get("mergeable_state") or raw.get("mergeStateStatus") or "").strip().lower(),
        base_sha=str(base.get("sha") or raw.get("baseRefOid") or "").strip().lower(),
    )


def _is_conflict(mergeable: Any, state: str) -> bool:
    return (
        mergeable is False
        or (isinstance(mergeable, str) and mergeable.strip().upper() == "CONFLICTING")
        or state.strip().lower() == "dirty"
    )


def _is_mergeable(mergeable: Any, state: str) -> bool:
    return not _is_conflict(mergeable, state) and (
        mergeable is True
        or (isinstance(mergeable, str) and mergeable.strip().upper() == "MERGEABLE")
    )


def _eval_checks(runs: Any, req: Any) -> tuple[bool, list[str]]:
    if not req:
        return True, []
    pairs = {(c.context, int(c.app_id)) for c in req}
    latest: Dict[tuple[str, int], tuple[tuple[int, str, int], str, str]] = {}
    for idx, run in enumerate(runs or ()):
        app = run.get("app")
        if not isinstance(app, Mapping) or app.get("id") is None:
            continue
        try:
            pair = (str(run.get("name") or ""), int(app["id"]))
        except (TypeError, ValueError):
            continue
        if pair not in pairs:
            continue
        key = check_run_recency_key(run, idx)
        if pair not in latest or key > latest[pair][0]:
            latest[pair] = (
                key,
                str(run.get("status") or "").strip().lower(),
                str(run.get("conclusion") or "").strip().lower(),
            )
    bad: list[str] = []
    for check in req:
        pair = (check.context, int(check.app_id))
        if pair not in latest:
            bad.append(f"{check.context}:missing")
        elif latest[pair][1] != "completed" or latest[pair][2] != "success":
            bad.append(f"{check.context}:{latest[pair][1]}/{latest[pair][2]}")
    return (not bad), bad


def _verify_receipts(
    repo: str,
    pr_num: int,
    sha: str,
    needed: Any,
    session_db: Optional[str],
    key_path: Optional[str],
    verify_fn: Any,
) -> tuple[bool, str]:
    rounds, per_round = needed if isinstance(needed, tuple) else (needed, 1)
    if rounds < 1 or per_round < 1:
        return False, f"invalid_review_threshold:{rounds}x{per_round}"
    if not session_db or not Path(session_db).is_file():
        return False, "session_db_missing"
    db_path = Path(session_db)
    r_db = receipts_db_path_for(db_path)
    ok_tb, tb_err = _check_receipts_trust_boundary(db_path, r_db)
    if not ok_tb:
        return False, tb_err
    try:
        con = open_readonly_sqlite(r_db, timeout=5.0)
        try:
            table_row = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                (PR_REVIEW_RECEIPTS_TABLE,),
            ).fetchone()
            if table_row is None:
                return False, "gemini_receipts_table_missing"
            rows = con.execute(
                "SELECT review_id, reviewer_slot, prompt_sha256, reply_sha256, reply "
                f"FROM {PR_REVIEW_RECEIPTS_TABLE} "
                "WHERE LOWER(repo)=LOWER(?) AND pr_number=? AND LOWER(head_sha)=LOWER(?)",
                (repo, pr_num, sha),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error as exc:
        return False, f"gemini_receipts_db_error:{exc}"

    req_total = rounds * per_round
    kf = Path(key_path) if key_path else None
    seen_sids: set[str] = set()
    by_slot: Dict[str, set[str]] = {}
    for rid, slot, psha, rsha, rtxt in rows:
        slot_norm = str(slot or "").strip().lower()
        if not slot_norm:
            continue
        rec, _ = verify_fn(
            db_path=db_path,
            role=slot_norm,
            sid=str(rid or ""),
            head_sha=sha,
            pr_number=pr_num,
            repo=repo,
            expected_prompt_sha256=str(psha or ""),
            expected_reply_sha256=str(rsha or ""),
            inline_reply=str(rtxt or ""),
            strict_verdict_fn=parse_strict_final_verdict,
            hmac_key_file=kf,
        )
        if rec is not None:
            sid = str(rec.get("session_id") or rid or "").strip().lower()
            if sid and sid not in seen_sids:
                seen_sids.add(sid)
                by_slot.setdefault(slot_norm, set()).add(sid)

    if len(seen_sids) < req_total:
        return False, f"insufficient_gemini_receipts:{len(seen_sids)}/{req_total}"
    qual = sum(1 for sids in by_slot.values() if len(sids) >= rounds)
    if qual >= per_round:
        return True, "ok"
    return False, f"insufficient_reviewer_slot_diversity:{qual}/{per_round}"


def _emit_health_v1_cycle_ok(*, stream: Any = None) -> Dict[str, Any]:
    sha = next(
        (v for k in ("AIMBA_SCRIPTS_SHA", "AIMBA_RELEASE_TRAIN_SCRIPTS_SHA") if _HEX40.fullmatch(v := (os.environ.get(k) or "").strip().lower())),
        _signal_resolve_scripts_sha(),
    )
    pl: Dict[str, Any] = {
        "schema_version": 1, "scripts_sha": sha,
        "state": "cycle_ok", "invocation_id": current_invocation_id(),
    }
    print(f"[aimba-health-v1] {json.dumps(pl, sort_keys=True)}", file=(sys.stdout if stream is None else stream), flush=True)
    return pl


def _chatgpt_fallback_allowed(rg: Any) -> bool:
    return (
        getattr(rg, "allow_chatgpt_fallback", False) is True
        and str(getattr(rg, "eval_provider", "") or "").strip() == "gemini_with_chatgpt_fallback"
    )


def _verify_chatgpt_fallback_evidence(
    gh: Any, repo: str, pr_num: int, sha: str, session_db: Optional[str],
    *, prior_reason: str, verify_evidence_fn: Any = verify_review_evidence,
) -> tuple[bool, str]:
    if not session_db or not Path(session_db).is_file():
        return False, f"{prior_reason};chatgpt_fallback:session_db_missing"
    raw_c = gh._run_with_transient_retry(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr_num}/comments?per_page=100"]
    )
    comments = [str(x["body"]) for x in _flatten(raw_c) if isinstance(x.get("body"), str) and x["body"].strip()]
    ok, reason = verify_evidence_fn(
        comments, sha,
        session_verifier=make_sqlite_session_verifier(Path(session_db), repo=repo),
        pr_number=pr_num, repo=repo, min_schema_version=EVIDENCE_SCHEMA_V2,
    )
    return (True, "ok_chatgpt_fallback") if ok else (False, f"{prior_reason};chatgpt_fallback:{reason}")


def _trigger_behind_update_branch(gh: Any, repo: str, pr: _Cand, *, scope_key: str) -> tuple[bool, str]:
    from gh_transient_retry import RateLimitExceededError

    if getattr(gh, "dry_run", False):
        return False, "branch_behind_dry_run"
    now = time.monotonic()
    key = (scope_key, repo.strip().lower(), pr.number, pr.head_sha.lower())
    sent_at = _BEHIND_UPDATE_SENT.get(key)
    if sent_at is not None and (now - sent_at) < _BEHIND_UPDATE_TTL_SECONDS:
        return False, "branch_behind_update_already_triggered"
    try:
        gh._run_with_transient_retry(
            ["gh", "api", "-X", "PUT", f"repos/{repo}/pulls/{pr.number}/update-branch", "--input", "-"],
            input_text=json.dumps({"expected_head_sha": pr.head_sha}),
        )
    except RateLimitExceededError:
        raise
    except Exception as exc:
        return False, f"branch_behind_update_failed:{type(exc).__name__}:{exc}"
    if len(_BEHIND_UPDATE_SENT) >= 512:
        _BEHIND_UPDATE_SENT.clear()
    _BEHIND_UPDATE_SENT[key] = now
    return False, "branch_behind_update_triggered"


def _write_cb(cb_path: str | Path, payload: Mapping[str, Any]) -> None:
    target = Path(cb_path)
    if os.path.islink(target) or os.path.islink(target.parent):
        raise RuntimeError(f"symlink circuit breaker: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(
        str(tmp),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    fd_owned = True
    try:
        os.fchmod(fd, 0o600)
        raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb") as fh:
            fd_owned = False
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        if fd_owned:
            os.close(fd)
        tmp.unlink(missing_ok=True)
        raise
    if os.path.islink(target):
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"symlink circuit breaker: {target}")
    os.replace(tmp, target)
    dir_fd = os.open(str(target.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _safe_write_cb(cb_path: str | Path, payload: Mapping[str, Any]) -> bool:
    try:
        _write_cb(cb_path, payload)
        return True
    except Exception as exc:
        print(
            f"[single-pr-squash] WARNING: failed to write circuit breaker {cb_path}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return False


def _verify_review_gate(
    gh: Any,
    repo: str,
    pr: _Cand,
    prof: Any,
    session_db: Optional[str],
    verify_fn: Any,
    *,
    verify_evidence_fn: Any,
    receipt_public_key_pem: str | bytes | None = None,
    require_receipt_signature: Optional[bool] = None,
) -> tuple[bool, str]:
    rg = prof.review_gate
    if rg.provider == "owner_gate_and_review_evidence":
        return verify_single_pr_owner_gate_receipt(
            gh,
            repo,
            pr.number,
            pr.head_sha,
            pr.created_at,
            prof,
            session_db,
            verify_evidence_fn=verify_evidence_fn,
            public_key_pem=receipt_public_key_pem,
            require_signature=require_receipt_signature,
        )
    ok_rec, rec_reason = _verify_receipts(
        repo,
        pr.number,
        pr.head_sha,
        (rg.clean_review_rounds, rg.reviews_per_round),
        session_db,
        rg.gemini_hmac_key_path,
        verify_fn,
    )
    if not ok_rec and _chatgpt_fallback_allowed(rg):
        ok_rec, rec_reason = _verify_chatgpt_fallback_evidence(
            gh, repo, pr.number, pr.head_sha, session_db,
            prior_reason=rec_reason, verify_evidence_fn=verify_evidence_fn,
        )
    return ok_rec, rec_reason


def _check_gates(
    gh: Any,
    repo: str,
    pr: _Cand,
    prof: Any,
    session_db: Optional[str],
    verify_fn: Any,
    *,
    sleep_fn: Callable[[float], None] = time.sleep,
    mergeable_poll_max_retries: int = _MERGEABLE_POLL_MAX_RETRIES,
    mergeable_poll_interval_seconds: float = _MERGEABLE_POLL_INTERVAL_SECONDS,
    poll_budget: Optional[Dict[str, float]] = None,
    behind_scope_key: str = "",
    verify_evidence_fn: Any = verify_review_evidence,
    receipt_public_key_pem: str | bytes | None = None,
    require_receipt_signature: Optional[bool] = None,
) -> tuple[bool, str]:
    validate_single_pr_squash_profile(prof, enforce_active_review_gate=True)
    ok_rec, rec_reason = _verify_review_gate(
        gh, repo, pr, prof, session_db, verify_fn,
        verify_evidence_fn=verify_evidence_fn,
        receipt_public_key_pem=receipt_public_key_pem,
        require_receipt_signature=require_receipt_signature,
    )
    if not ok_rec:
        return False, rec_reason

    ok_ci, ci_bad = _eval_checks(gh.get_check_runs(pr.head_sha), prof.required_ci.checks)
    if not ok_ci:
        return False, "ci_not_green:" + ",".join(ci_bad)

    ms = pr.mergeable_state
    if not _is_mergeable(pr.mergeable, pr.mergeable_state):
        retries_left = max(0, int(mergeable_poll_max_retries))
        interval = max(0.0, float(mergeable_poll_interval_seconds))
        while True:
            guard = get_active_signal_guard()
            if guard is not None and guard.is_cancelled():
                raise RunCancelledError("Run cancelled while checking PR mergeability")
            raw_det = gh._run_with_transient_retry(["gh", "api", f"repos/{repo}/pulls/{pr.number}"])
            det = json.loads(raw_det or "{}")
            head_obj = det.get("head") if isinstance(det, Mapping) else None
            live_sha = str(
                (head_obj.get("sha") if isinstance(head_obj, Mapping) else "")
                or (det.get("headRefOid") if isinstance(det, Mapping) else "")
                or ""
            ).strip().lower()
            if not live_sha or live_sha != pr.head_sha:
                return False, "stale_head_sha"
            mv = det.get("mergeable") if isinstance(det, Mapping) else None
            ms = str(
                (det.get("mergeable_state") if isinstance(det, Mapping) else "")
                or (det.get("mergeStateStatus") if isinstance(det, Mapping) else "")
                or ""
            ).strip().lower()
            if _is_conflict(mv, ms):
                return False, "merge_conflict"
            if _is_mergeable(mv, ms):
                break
            if mv is not None or retries_left <= 0:
                return False, "mergeable_unknown"
            if poll_budget is not None:
                remaining = float(poll_budget.get("remaining", 0.0))
                if interval > 0.0:
                    if remaining < interval:
                        return False, "mergeable_unknown"
                    poll_budget["remaining"] = remaining - interval
                elif remaining <= 0.0:
                    return False, "mergeable_unknown"
            guard = get_active_signal_guard()
            if guard is not None and guard.is_cancelled():
                raise RunCancelledError("Run cancelled before mergeable poll sleep")
            sleep_fn(interval)
            retries_left -= 1

    ok_files, files_reason = _check_pr_files_gates(gh, repo, pr, prof)
    if not ok_files:
        return False, files_reason

    if prof.merge_strategy.max_diff_bytes is not None:
        diff_txt = gh._run_with_transient_retry(
            ["gh", "api", "-H", "Accept: application/vnd.github.v3.diff", f"repos/{repo}/pulls/{pr.number}"]
        )
        nb = len((diff_txt or "").encode("utf-8"))
        if nb > prof.merge_strategy.max_diff_bytes:
            return False, f"diff_too_large:{nb}>{prof.merge_strategy.max_diff_bytes}"

    if prof.branch_protection.strict_status_checks and ms == "behind":
        return _trigger_behind_update_branch(gh, repo, pr, scope_key=behind_scope_key)

    return True, "ok"


def _run_transient_cleanup(gh: Any, args: list[str]) -> str:
    try:
        params = inspect.signature(gh._run_with_transient_retry).parameters
    except (TypeError, ValueError):
        params = {}
    if "allow_during_cleanup" in params or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    ):
        return gh._run_with_transient_retry(args, allow_during_cleanup=True)
    return gh._run_with_transient_retry(args)


def _build_cb_payload(
    repo: str, pr: _Cand, merge_sha: str, service: Optional[str], error: str,
    *,
    reason: Optional[str] = None,
    merge_exc: Optional[BaseException] = None,
    fallback_exc: Optional[BaseException] = None,
    relock_exc: Optional[BaseException] = None,
    deploy_exc: Optional[BaseException] = None,
    deploy_deferred_reason: Optional[str] = None,
    returncode: Optional[int] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {}
    if reason is not None:
        payload["reason"] = reason
    payload.update({"repo": repo, "pr_number": pr.number, "head_sha": pr.head_sha, "merge_sha": merge_sha, "service": service})
    if returncode is not None:
        payload["returncode"] = returncode
    if deploy_deferred_reason is not None:
        payload["deploy_deferred_reason"] = deploy_deferred_reason
    for k, ex in (("relock_error", relock_exc), ("deploy_error", deploy_exc), ("merge_error", merge_exc), ("fallback_error", fallback_exc)):
        if ex is not None:
            payload[k] = f"{type(ex).__name__}: {ex}"
    payload["error"] = error
    payload["timestamp"] = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return payload


def _run_deploy(
    repo: str,
    pr: _Cand,
    msha: str,
    svc: str,
    cb: Optional[str | Path],
    runner: Optional[Callable[..., Any]],
) -> None:
    cmd = (
        ["/usr/local/sbin/svc-deploy", svc]
        if os.geteuid() == 0
        else ["sudo", "-n", "/usr/local/sbin/svc-deploy", svc]
    )
    rc = 0
    err = ""
    try:
        proc = (
            runner(cmd)
            if runner is not None
            else subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
        )
        rc = getattr(proc, "returncode", None)
        if rc is None:
            rc = 0 if proc else 1
        if rc != 0:
            err = str(getattr(proc, "stderr", "") or "").strip() or f"exit {rc}"
    except Exception as exc:
        rc = -1
        err = f"{type(exc).__name__}: {exc}"

    if rc != 0:
        if cb:
            _safe_write_cb(cb, _build_cb_payload(repo, pr, msha, svc, err, returncode=rc))
        raise RuntimeError(
            f"Post-merge deploy failed for {repo} PR #{pr.number} service={svc} rc={rc}: {err}"
        )


def _select_candidate_pr(
    gh: Any, repo: str, prof: Any, signal_guard: ShutdownSignalGuard,
    *,
    session_db: Optional[str], fetch_events_fn: Optional[Callable[..., Any]], verify_receipt_fn: Any,
    sleep_fn: Callable[[float], None], mergeable_poll_max_retries: int, mergeable_poll_interval_seconds: float,
    mergeable_poll_budget_seconds: float,
    behind_scope_key: str = "",
    verify_evidence_fn: Any = verify_review_evidence,
    receipt_public_key_pem: str | bytes | None = None,
    require_receipt_signature: Optional[bool] = None,
) -> tuple[Optional[_Cand], set[int], list[Dict[str, Any]]]:
    from gh_transient_retry import RateLimitExceededError

    raw_prs = _flatten(gh._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/pulls?state=open&per_page=100"]))
    br_re = re.compile(prof.merge_strategy.target_branch_pattern)
    cands: list[_Cand] = []
    skipped: list[tuple[int, str]] = []
    for raw in raw_prs:
        cand = _norm(raw)
        if cand is None or not br_re.search(cand.base_ref):
            continue
        if cand.is_draft:
            skipped.append((cand.number, "draft"))
            continue
        if _is_conflict(cand.mergeable, cand.mergeable_state):
            skipped.append((cand.number, "merge_conflict"))
            continue
        blk = sorted(cand.labels & _BLK_LBL)
        if blk:
            skipped.append((cand.number, "blocking_label:" + ",".join(blk)))
            continue
        if not _HEX40.fullmatch(cand.head_sha):
            skipped.append((cand.number, "invalid_head_sha"))
            continue
        cands.append(cand)

    hp = prof.hotfix_priority
    trusted_hf: set[int] = set()
    if hp.enabled:
        hp_lbl = hp.label.strip().lower()
        trusted = resolve_repo_trusted_logins(repo, profile=prof)
        ev_fn = fetch_events_fn or (
            lambda r, n, p: gh._run_with_transient_retry(
                ["gh", "api", f"repos/{r}/issues/{n}/events?per_page=100&page={p}"]
            )
        )
        for cand in cands:
            if hp_lbl in cand.labels and (
                not hp.trusted_only
                or verify_trusted_p0_hotfix_actor(
                    repo, cand.number, label=hp.label, trusted_logins=trusted, fetch_events_fn=ev_fn,
                )[0]
            ):
                trusted_hf.add(cand.number)

    sel: Optional[_Cand] = None
    poll_budget: Dict[str, float] = {"remaining": max(0.0, float(mergeable_poll_budget_seconds))}
    for cand in sort_prs_with_p0_hotfix(cands, trusted_hotfix_prs=frozenset(trusted_hf)):
        if signal_guard.is_cancelled():
            raise RunCancelledError("Run cancelled during candidate scan")
        try:
            ok_pr, reason = _check_gates(
                gh, repo, cand, prof, session_db, verify_receipt_fn,
                sleep_fn=sleep_fn,
                mergeable_poll_max_retries=mergeable_poll_max_retries,
                mergeable_poll_interval_seconds=mergeable_poll_interval_seconds,
                poll_budget=poll_budget,
                behind_scope_key=behind_scope_key,
                verify_evidence_fn=verify_evidence_fn,
                receipt_public_key_pem=receipt_public_key_pem,
                require_receipt_signature=require_receipt_signature,
            )
        except Exception as exc:
            if isinstance(exc, RateLimitExceededError):
                raise
            skipped.append((cand.number, f"gate_error:{type(exc).__name__}:{exc}"))
            continue
        if ok_pr:
            sel = cand
            break
        skipped.append((cand.number, reason))
    return sel, trusted_hf, [{"number": n, "reason": r} for n, r in skipped]


def _unlock_merge_and_relock(
    gh: Any, repo: str, sel: _Cand, prof: Any, cb: Optional[str | Path],
) -> tuple[str, Optional[BaseException], Optional[BaseException], Optional[BaseException]]:
    checks = [c.context for c in prof.required_ci.checks]
    specs = [(c.context, c.app_id) for c in prof.required_ci.checks] if prof.required_ci.source == "inline_checks" else None
    bp = prof.branch_protection
    merged_sha = ""
    merge_exc: Optional[BaseException] = None
    merge_fallback_exc: Optional[BaseException] = None
    relock_exc: Optional[BaseException] = None
    unlock_attempted = False

    try:
        unlock_attempted = True
        _reconcile_main_with_profile(
            gh, checks, specs,
            dataclasses.replace(prof, branch_protection=dataclasses.replace(bp, lock_main=False)),
        )
        try:
            raw_merge = gh._run(
                ["gh", "api", "-X", "PUT", f"repos/{repo}/pulls/{sel.number}/merge", "--input", "-"],
                input_text=json.dumps({"sha": sel.head_sha, "merge_method": "squash"}),
            )
            m_obj = json.loads(raw_merge or "{}")
            cand_sha = str(m_obj.get("sha") or "").strip() if isinstance(m_obj, Mapping) else ""
            if not (isinstance(m_obj, Mapping) and m_obj.get("merged") is True and _HEX40.fullmatch(cand_sha)):
                raise RuntimeError(
                    f"Malformed merge response for {repo} PR #{sel.number}: "
                    f"merged={m_obj.get('merged') if isinstance(m_obj, Mapping) else None!r}, sha={cand_sha!r}"
                )
            merged_sha = cand_sha
        except (Exception, RunCancelledError) as exc:
            try:
                raw_det = _run_transient_cleanup(gh, ["gh", "api", f"repos/{repo}/pulls/{sel.number}"])
                det = json.loads(raw_det or "{}")
                det_head = det.get("head") if isinstance(det, Mapping) else None
                det_head_sha = str(det_head.get("sha") or "").strip().lower() if isinstance(det_head, Mapping) else ""
                det_base = det.get("base") if isinstance(det, Mapping) else None
                det_base_ref = str(det_base.get("ref") or "").strip() if isinstance(det_base, Mapping) else ""
                ms = (
                    str(det.get("merge_commit_sha") or "").strip()
                    if (
                        isinstance(det, Mapping)
                        and det.get("merged") is True
                        and det_head_sha == sel.head_sha.lower()
                        and det_base_ref == prof.default_branch
                    )
                    else ""
                )
                if ms and _HEX40.fullmatch(ms):
                    merged_sha = ms
                else:
                    merge_exc = exc
            except (Exception, RunCancelledError) as fb_exc:
                merge_exc = exc
                merge_fallback_exc = fb_exc
                if cb:
                    _safe_write_cb(cb, _build_cb_payload(
                        repo, sel, "", prof.post_merge_deploy.deploy_service,
                        f"{type(exc).__name__}: {exc}; fallback={type(fb_exc).__name__}: {fb_exc}",
                        reason="merge_outcome_unknown", merge_exc=exc, fallback_exc=fb_exc,
                    ))
    except (Exception, RunCancelledError) as exc:
        merge_exc = exc
    finally:
        if unlock_attempted or merged_sha:
            try:
                _reconcile_main_with_profile(
                    gh, checks, specs,
                    dataclasses.replace(prof, branch_protection=dataclasses.replace(bp, lock_main=True)),
                    allow_during_cleanup=True,
                )
            except (Exception, RunCancelledError) as exc:
                relock_exc = exc
    return merged_sha, merge_exc, merge_fallback_exc, relock_exc


def _finalize_merge_and_deploy(
    repo: str, sel: _Cand, prof: Any, cb: Optional[str | Path],
    *,
    merged_sha: str, merge_exc: Optional[BaseException], merge_fallback_exc: Optional[BaseException],
    relock_exc: Optional[BaseException], is_hf: bool, sk_out: list[Dict[str, Any]],
    deploy_runner_fn: Optional[Callable[..., Any]],
    cycle_deadline: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
    min_deploy_budget_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    svc = prof.post_merge_deploy.deploy_service
    if relock_exc is not None and cb:
        init_reason = "merge_and_relock_failed" if merge_exc is not None else "relock_failed"
        _safe_write_cb(cb, _build_cb_payload(
            repo, sel, merged_sha, svc, f"{type(relock_exc).__name__}: {relock_exc}",
            reason=init_reason, relock_exc=relock_exc, merge_exc=merge_exc, fallback_exc=merge_fallback_exc,
        ))

    deploy_exc: Optional[Exception] = None
    deploy_deferred_reason: Optional[str] = None
    if merged_sha and svc:
        rem = (cycle_deadline - clock_fn()) if cycle_deadline is not None else None
        ok_budget, budget_reason = check_deploy_cycle_budget(
            rem, min_deploy_budget_seconds=min_deploy_budget_seconds,
        )
        if not ok_budget:
            deploy_deferred_reason = budget_reason
        else:
            try:
                _run_deploy(repo, sel, merged_sha, svc, cb, deploy_runner_fn)
            except Exception as exc:
                deploy_exc = exc

    if relock_exc is not None:
        if cb and (deploy_exc is not None or deploy_deferred_reason is not None):
            cb_reason = "relock_and_deploy_failed" if deploy_exc is not None else ("merge_and_relock_failed" if merge_exc is not None else "relock_failed")
            _safe_write_cb(cb, _build_cb_payload(
                repo, sel, merged_sha, svc, f"{type(relock_exc).__name__}: {relock_exc}",
                reason=cb_reason, relock_exc=relock_exc, deploy_exc=deploy_exc,
                deploy_deferred_reason=deploy_deferred_reason,
                merge_exc=merge_exc, fallback_exc=merge_fallback_exc,
            ))
        def_suffix = f"; deploy_deferred={deploy_deferred_reason}" if deploy_deferred_reason is not None else ""
        if deploy_exc is not None:
            raise RuntimeError(f"Post-merge deploy and relock failed: deploy={deploy_exc}; relock={relock_exc}") from relock_exc
        if merge_exc is not None:
            raise RuntimeError(f"Merge and post-merge relock failed: merge={merge_exc}; relock={relock_exc}{def_suffix}") from relock_exc
        raise RuntimeError(f"Post-merge relock failed: {relock_exc}{def_suffix}") from relock_exc

    if deploy_exc is not None:
        raise deploy_exc
    if merge_exc is not None:
        raise merge_exc
    if not merged_sha:
        raise RuntimeError(f"Merge completed without valid merge SHA for {repo} PR #{sel.number}")

    if deploy_deferred_reason is not None:
        pd_path = pending_deploy_path_for(cb)
        try:
            write_pending_deploy_marker(
                pd_path, repo=repo, pr_number=sel.number, head_sha=sel.head_sha,
                merge_sha=merged_sha, service=svc, reason=deploy_deferred_reason,
            )
        except Exception as exc:
            if cb:
                _safe_write_cb(cb, _build_cb_payload(repo, sel, merged_sha, svc, f"pending_deploy_persist_failed:{exc}", reason="deploy_deferred_persist_failed"))
            raise RuntimeError(f"Post-merge deploy deferred and marker persist failed: {exc}") from exc
        emit_deploy_deferred_health(repo, merged_sha, deploy_deferred_reason)
        return {
            "mode": "single_pr_squash", "repo": repo, "status": "merged_deploy_deferred", "promoted": True,
            "retry_class": "blocked_transient", "retry_after_seconds": 60, "blocker_kind": "deploy_budget",
            "pr_number": sel.number, "head_sha": sel.head_sha, "merge_sha": merged_sha,
            "trusted_p0_hotfix": is_hf, "deploy_service": svc, "pending_deploy_path": str(pd_path),
            "deployed": False, "deploy_deferred_reason": deploy_deferred_reason, "skipped_prs": sk_out,
        }
    return {
        "mode": "single_pr_squash", "repo": repo, "status": "merged", "promoted": True,
        "retry_class": "progress", "retry_after_seconds": 0, "blocker_kind": "none",
        "pr_number": sel.number, "head_sha": sel.head_sha, "merge_sha": merged_sha,
        "trusted_p0_hotfix": is_hf, "deploy_service": svc,
        "deployed": bool(merged_sha and svc), "skipped_prs": sk_out,
    }


def _resolve_cycle_deadline_from_env(cycle_deadline: Optional[float], clock_fn: Callable[[], float]) -> Optional[float]:
    if cycle_deadline is not None:
        return cycle_deadline
    import math
    raw_rem = (os.environ.get("AIMBA_SINGLE_PR_REMAINING_BUDGET_SECONDS") or "").strip()
    if not raw_rem:
        return None
    rem_val = float(raw_rem)
    if not math.isfinite(rem_val) or rem_val <= 0.0 or rem_val > 3600.0:
        raise ValueError(f"AIMBA_SINGLE_PR_REMAINING_BUDGET_SECONDS={raw_rem!r} out of bounds (0, 3600]")
    return clock_fn() + rem_val


def run_single_pr_squash(
    repo: str,
    *,
    dry_run: bool = False,
    lock_file: Optional[str] = None,
    circuit_breaker_path: Optional[str] = None,
    profiles_dir: Optional[Path] = None,
    session_db: Optional[str] = DEFAULT_SESSION_DB,
    github_cli_cls: Any = GitHubCLI,
    deploy_runner_fn: Optional[Callable[..., Any]] = None,
    fetch_events_fn: Optional[Callable[..., Any]] = None,
    verify_receipt_fn: Any = verify_gemini_pr_review_receipt,
    verify_evidence_fn: Any = verify_review_evidence,
    receipt_public_key_pem: str | bytes | None = None,
    require_receipt_signature: Optional[bool] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    mergeable_poll_max_retries: int = _MERGEABLE_POLL_MAX_RETRIES,
    mergeable_poll_interval_seconds: float = _MERGEABLE_POLL_INTERVAL_SECONDS,
    mergeable_poll_budget_seconds: float = _MERGEABLE_POLL_BUDGET_SECONDS,
    cycle_deadline: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Dict[str, Any]:
    if repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS:
        raise RuntimeError(f"forbidden repo: {repo}")
    env_pdir = (os.environ.get("AIMBA_REPO_PROFILES_DIR") or "").strip()
    prof = get_repo_profile(
        repo,
        profiles_dir if profiles_dir is not None else (Path(env_pdir) if env_pdir else DEFAULT_REPO_PROFILES_DIR),
    )
    if prof.enabled is not True:
        raise RuntimeError(f"profile.enabled is false for {prof.repo}")
    if prof.merge_strategy.mode != "single_pr_squash":
        raise RuntimeError(f"mode is {prof.merge_strategy.mode!r} for {prof.repo}")
    ok_auto, auto_reason = check_profile_allows_auto_squash(prof)
    if not ok_auto:
        raise RuntimeError(f"{auto_reason} for {prof.repo}")
    try:
        validate_single_pr_squash_profile(prof, enforce_active_review_gate=True)
    except RepoProfileError as exc:
        raise RuntimeError(str(exc)) from exc
    min_deploy_budget = resolve_min_deploy_budget_seconds() if prof.post_merge_deploy.deploy_service else None
    cycle_deadline = _resolve_cycle_deadline_from_env(cycle_deadline, clock_fn)

    cb = circuit_breaker_path or prof.post_merge_deploy.circuit_breaker_path
    if cb and os.path.lexists(cb):
        return {
            "mode": "single_pr_squash", "repo": repo, "status": "circuit_open", "promoted": False,
            "retry_class": "blocked_permanent", "retry_after_seconds": 300,
            "blocker_kind": "circuit_open", "circuit_breaker_path": str(cb),
        }

    lock_path = Path(lock_file or prof.state_isolation.lock_file)
    with os.fdopen(_open_lock_file(lock_path), "r+", encoding="utf-8") as lf:
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {
                "mode": "single_pr_squash", "repo": repo, "status": "skipped_train_active", "promoted": False,
                "retry_class": "blocked_transient", "retry_after_seconds": 60, "blocker_kind": "lock_contention",
            }
        _write_lock_metadata(lf.fileno())

        active_guard = get_active_signal_guard()
        guard_cm = (
            contextlib.nullcontext(active_guard)
            if active_guard is not None
            else ShutdownSignalGuard()
        )
        with guard_cm as signal_guard:
            if signal_guard.is_cancelled():
                raise RunCancelledError("Run cancelled before pending deploy recovery")
            pd_res = try_recover_pending_deploy(
                repo, prof, cb, dry_run=dry_run, cycle_deadline=cycle_deadline, clock_fn=clock_fn,
                min_deploy_budget=min_deploy_budget, deploy_runner_fn=deploy_runner_fn,
                cand_cls=_Cand, run_deploy_fn=_run_deploy, emit_cycle_ok_fn=_emit_health_v1_cycle_ok,
                is_cancelled_fn=signal_guard.is_cancelled, cancelled_exc_cls=RunCancelledError,
            )
            if pd_res is not None:
                return pd_res
            gh = github_cli_cls(repo, dry_run=dry_run)
            from gh_transient_retry import check_github_rate_limit_budget

            check_github_rate_limit_budget(gh._run)
            sel, trusted_hf, sk_out = _select_candidate_pr(
                gh, repo, prof, signal_guard,
                session_db=session_db,
                fetch_events_fn=fetch_events_fn,
                verify_receipt_fn=verify_receipt_fn,
                sleep_fn=sleep_fn,
                mergeable_poll_max_retries=mergeable_poll_max_retries,
                mergeable_poll_interval_seconds=mergeable_poll_interval_seconds,
                mergeable_poll_budget_seconds=mergeable_poll_budget_seconds,
                behind_scope_key=str(lock_path),
                verify_evidence_fn=verify_evidence_fn,
                receipt_public_key_pem=receipt_public_key_pem,
                require_receipt_signature=require_receipt_signature,
            )
            if sel is None:
                _emit_health_v1_cycle_ok()
                return {
                    "mode": "single_pr_squash", "repo": repo, "status": "no_eligible_prs",
                    "promoted": False, "retry_class": "idle", "retry_after_seconds": 120,
                    "blocker_kind": "none", "skipped_prs": sk_out,
                }

            is_hf = sel.number in trusted_hf
            if dry_run:
                _emit_health_v1_cycle_ok()
                return {
                    "mode": "single_pr_squash", "repo": repo, "status": "dry_run_selected",
                    "promoted": False, "retry_class": "idle", "retry_after_seconds": 120,
                    "blocker_kind": "none", "pr_number": sel.number, "head_sha": sel.head_sha,
                    "trusted_p0_hotfix": is_hf, "skipped_prs": sk_out,
                }

            if signal_guard.is_cancelled():
                raise RunCancelledError("Run cancelled before unlock and merge")

            if prof.post_merge_deploy.deploy_service and cycle_deadline is not None:
                ok_budget, budget_reason = check_deploy_cycle_budget(
                    cycle_deadline - clock_fn(), min_deploy_budget_seconds=min_deploy_budget,
                )
                if not ok_budget:
                    return {
                        "mode": "single_pr_squash", "repo": repo, "status": "deferred_deploy_budget",
                        "promoted": False, "retry_class": "blocked_transient", "retry_after_seconds": 60,
                        "blocker_kind": "deploy_budget", "pr_number": sel.number, "head_sha": sel.head_sha,
                        "detail": budget_reason, "skipped_prs": sk_out,
                    }

            merged_sha, merge_exc, merge_fallback_exc, relock_exc = _unlock_merge_and_relock(
                gh, repo, sel, prof, cb
            )
            res = _finalize_merge_and_deploy(
                repo, sel, prof, cb,
                merged_sha=merged_sha, merge_exc=merge_exc,
                merge_fallback_exc=merge_fallback_exc, relock_exc=relock_exc,
                is_hf=is_hf, sk_out=sk_out, deploy_runner_fn=deploy_runner_fn,
                cycle_deadline=cycle_deadline, clock_fn=clock_fn,
                min_deploy_budget_seconds=min_deploy_budget,
            )
            if res.get("status") != "merged_deploy_deferred":
                _emit_health_v1_cycle_ok()
            return res
