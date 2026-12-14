"""Owner evaluation dispatch helpers: per-owner transient retry, fallback, and Stage 1 parallel dispatch."""
from __future__ import annotations

import hashlib
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as _default_ra
from release_train_eleven_questions import prompt_requires_eleven_questions
from release_train_evidence import _owner_prompt_matches
from release_train_owner_scope import collect_disjoint_pr_owner_scopes
from release_train_owner_state import (
    DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    _find_domain_scope_approval,
    _scan_dual_db,
    _select_unblocked_approve,
    _validate_reuse_lookup_inputs,
    canonical_prompt_sha256,
    find_reusable_owner_approval_in_receipts,
)

DEFAULT_OWNER_MAX_WORKERS = 4


def _collect_approval_session_ids(approval: Any) -> List[str]:
    raw_sids = (getattr(approval, "session_id", ""), *(getattr(approval, "reused_session_ids", ()) or ()))
    return list(dict.fromkeys(str(s).strip() for s in raw_sids if s and str(s).strip()))


def find_per_pr_owner_scope_approval_in_receipts(
    session_db: Path,
    *,
    release_sha: str,
    expected_owner: str,
    expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    base_sha: Optional[str] = None,
    domain_scope_fingerprint: Optional[str] = None,
    chief_owner: str = "A",
    domain_scope_max_age_seconds: Optional[float] = DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    now_ts: Optional[float] = None,
    repo: Optional[str] = None,
    repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> Optional[Tuple[Any, str]]:
    """Fail-Closed conjunctive per-PR Stage 1 Owner reuse after whole-domain fingerprint miss."""
    if not (base_sha and domain_scope_fingerprint and pr_head_shas and repo_root is not None and owners_cfg is not None):
        return None
    validated = _validate_reuse_lookup_inputs(
        session_db, expected_owner=expected_owner, release_sha=release_sha, expected_prompt=expected_prompt, repo=repo
    )
    if validated is None:
        return None
    oid, r_sha, effective_repo = validated
    if oid == (chief_owner or "A").strip().upper():
        return None
    b_sha = base_sha.strip().lower()
    canon_sha = canonical_prompt_sha256(expected_prompt)
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    exact_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=None, expected_repo=effective_repo,
    )
    if exact_recs is None or _select_unblocked_approve(exact_recs, forbidden)[1]:
        return None
    _dom_hit, had_dom_reject = _find_domain_scope_approval(
        session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=domain_scope_fingerprint.strip().lower(),
        canon_sha=canon_sha, expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
        forbidden=forbidden, verify_owner_session_fn=verify_owner_session_fn,
        max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
    )
    if had_dom_reject:
        return None
    impacted = collect_disjoint_pr_owner_scopes(
        Path(repo_root), owner_id=oid, owners_cfg=owners_cfg, base_sha=b_sha, release_sha=r_sha,
        pr_head_shas=pr_head_shas, expected_pr_numbers=expected_pr_numbers, repo=effective_repo,
        batch_raw_diff_entries=batch_raw_diff_entries, pr_raw_diff_cache=pr_raw_diff_cache,
    )
    if impacted is None:
        return None
    used_sessions = set(forbidden)
    matched: List[Tuple[int, str, Any]] = []
    for pr_num, _h_sha, pr_fp in impacted:
        pr_hit, _had_pr_rej = _find_domain_scope_approval(
            session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=pr_fp, canon_sha=canon_sha,
            expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
            forbidden=used_sessions, verify_owner_session_fn=verify_owner_session_fn,
            max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
            require_prompt_fp_match=False,
        )
        if pr_hit is None:
            return None
        ap = pr_hit[0]
        used_sessions.add(ap.session_id.lower())
        matched.append((pr_num, pr_fp, ap))
    pr_tags = ",".join(f"#{n}@{fp[:12]}({ap.session_id})" for n, fp, ap in matched)
    primary = matched[0][2]
    rebound = _default_ra.OwnerApproval(
        owner=primary.owner, release_sha=r_sha, session_id=primary.session_id,
        verdict=primary.verdict, rejected_prs=primary.rejected_prs, batch_block=primary.batch_block,
        summary=f"[reused per_pr_owner_scope_fingerprint:{pr_tags}] {primary.summary}",
        reused_session_ids=tuple(ap.session_id for _, _, ap in matched),
    )
    return rebound, f"per_pr_owner_scope_fingerprint:{pr_tags}"


def _lookup_reusable_owner_approval(
    *,
    session_db: str,
    last_good_sha: str,
    owner_id: str,
    prompt: str,
    prompt_sha: str,
    forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    use_canonical_receipt_reuse: bool,
    base_sha: Optional[str] = None,
    domain_scope_fingerprint: Optional[str] = None,
    chief_owner: str = "A",
    repo: Optional[str] = None,
    repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> Tuple[Optional[Any], str]:
    """Lookup reusable verified APPROVE via unified dual-DB canonical guard or injected test finder."""
    if use_canonical_receipt_reuse:
        hit = find_reusable_owner_approval_in_receipts(
            Path(session_db), release_sha=last_good_sha, expected_owner=owner_id, expected_prompt=prompt,
            owner_prompt_matcher=_owner_prompt_matches, forbidden_sessions=list(forbidden_sessions),
            verify_owner_session_fn=verify_owner_session_fn, base_sha=base_sha,
            domain_scope_fingerprint=domain_scope_fingerprint, chief_owner=chief_owner, repo=repo,
        )
        if hit is not None:
            return hit[0], hit[1]
        per_pr_hit = find_per_pr_owner_scope_approval_in_receipts(
            Path(session_db), release_sha=last_good_sha, expected_owner=owner_id, expected_prompt=prompt,
            owner_prompt_matcher=_owner_prompt_matches, forbidden_sessions=list(forbidden_sessions),
            verify_owner_session_fn=verify_owner_session_fn, base_sha=base_sha,
            domain_scope_fingerprint=domain_scope_fingerprint, chief_owner=chief_owner, repo=repo,
            repo_root=repo_root, owners_cfg=owners_cfg, pr_head_shas=pr_head_shas,
            expected_pr_numbers=expected_pr_numbers, batch_raw_diff_entries=batch_raw_diff_entries,
            pr_raw_diff_cache=pr_raw_diff_cache,
        )
        if per_pr_hit is not None:
            return per_pr_hit[0], per_pr_hit[1]
        return None, ""
    reused = find_verified_owner_session_fn(
        Path(session_db),
        last_good_sha,
        expected_owner=owner_id,
        expected_prompt_sha256=prompt_sha,
        forbidden_sessions=list(forbidden_sessions),
        verify_owner_session_fn=verify_owner_session_fn,
    )
    if reused is not None:
        return reused, "sqlite_exact"
    return None, ""


def _try_reuse_owner_approval(
    *,
    session_db: str,
    last_good_sha: str,
    owner_id: str,
    prompt: str,
    prompt_sha: str,
    forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    use_canonical_receipt_reuse: bool,
    base_sha: Optional[str] = None,
    domain_scope_fingerprint: Optional[str] = None,
    chief_owner: str = "A",
    repo: Optional[str] = None,
    repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> Optional[Any]:
    """Return verified APPROVE from SQLite/receipts and log reuse to stderr, or None."""
    reused, reuse_via = _lookup_reusable_owner_approval(
        session_db=session_db,
        last_good_sha=last_good_sha,
        owner_id=owner_id,
        prompt=prompt,
        prompt_sha=prompt_sha,
        forbidden_sessions=forbidden_sessions,
        verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        use_canonical_receipt_reuse=use_canonical_receipt_reuse,
        base_sha=base_sha,
        domain_scope_fingerprint=domain_scope_fingerprint,
        chief_owner=chief_owner,
        repo=repo,
        repo_root=repo_root,
        owners_cfg=owners_cfg,
        pr_head_shas=pr_head_shas,
        expected_pr_numbers=expected_pr_numbers,
        batch_raw_diff_entries=batch_raw_diff_entries,
        pr_raw_diff_cache=pr_raw_diff_cache,
    )
    if reused is not None and reused.verdict == "APPROVE":
        fp_tag = (
            f", base={base_sha[:12]}, fp={domain_scope_fingerprint[:12]}"
            if (base_sha and domain_scope_fingerprint)
            else ""
        )
        print(
            f"[release-train] reused verified Owner {owner_id} APPROVE from SQLite ({reuse_via}, "
            f"sha={last_good_sha[:12]}{fp_tag}, session={reused.session_id})",
            file=sys.stderr,
        )
        return reused
    return None


def _partition_stage1_owners(
    *,
    owner_prompts: Sequence[Tuple[str, str]],
    last_good_sha: str,
    session_db: str,
    base_forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    use_canonical_receipt_reuse: bool,
    base_sha: Optional[str] = None,
    domain_scope_fingerprints: Optional[Mapping[str, Optional[str]]] = None,
    chief_owner: str = "A",
    repo: Optional[str] = None,
    repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
) -> Tuple[Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]], List[Tuple[str, str, str]]]:
    """Resolve reusable Stage 1 approvals sequentially and return (results, pending)."""
    results: Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]] = {}
    active_forbidden = list(base_forbidden_sessions)
    pending: List[Tuple[str, str, str]] = []
    scope_fps = domain_scope_fingerprints or {}
    pr_raw_diff_cache: Dict[str, Optional[Dict[str, Any]]] = {}
    for oid, prompt in owner_prompts:
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        owner_fp = scope_fps.get(oid)
        reused = _try_reuse_owner_approval(
            session_db=session_db,
            last_good_sha=last_good_sha,
            owner_id=oid,
            prompt=prompt,
            prompt_sha=prompt_sha,
            forbidden_sessions=active_forbidden,
            verify_owner_session_fn=verify_owner_session_fn,
            find_verified_owner_session_fn=find_verified_owner_session_fn,
            use_canonical_receipt_reuse=use_canonical_receipt_reuse,
            base_sha=base_sha,
            domain_scope_fingerprint=owner_fp,
            chief_owner=chief_owner,
            repo=repo,
            repo_root=repo_root,
            owners_cfg=owners_cfg,
            pr_head_shas=pr_head_shas,
            expected_pr_numbers=expected_pr_numbers,
            batch_raw_diff_entries=batch_raw_diff_entries,
            pr_raw_diff_cache=pr_raw_diff_cache,
        )
        if reused is not None:
            results[oid] = (reused, None)
            active_forbidden.extend(_collect_approval_session_ids(reused))
        else:
            pending.append((oid, prompt, prompt_sha))
    return results, pending


def _cancel_pending_futures(futures: Sequence[Any], *, exclude: Any = None) -> None:
    """Best-effort cancel all futures except optional exclude."""
    for fut in futures:
        if fut is not exclude:
            fut.cancel()


def _run_stage1_owner_task(
    abort_event: threading.Event,
    dispatch_one: Callable[..., Tuple[Optional[Any], Optional[Dict[str, Any]]]],
    oid: str,
    prompt: str,
    prompt_sha: str,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Execute one Stage 1 owner dispatch unless aborted, signalling abort on any BaseException."""
    if abort_event.is_set():
        return None, None
    try:
        return dispatch_one(owner_id=oid, prompt=prompt, prompt_sha=prompt_sha)
    except BaseException:
        abort_event.set()
        raise


def _collect_completed_future(
    fut: Any,
    abort_event: threading.Event,
) -> Tuple[Optional[Tuple[Optional[Any], Optional[Dict[str, Any]]]], Optional[Exception]]:
    """Collect one completed future; catch Exception and signal abort, let non-Exception BaseException propagate."""
    try:
        return fut.result(), None
    except Exception as exc:
        abort_event.set()
        return None, exc


def _drain_parallel_futures(
    fut_to_oid: Dict[Any, str],
    abort_event: threading.Event,
) -> Tuple[Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]], Optional[Exception]]:
    """Drain completed futures, recording results or the first Exception and cancelling peers."""
    results: Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]] = {}
    first_err: Optional[Exception] = None
    all_futures = tuple(fut_to_oid)
    for fut in as_completed(fut_to_oid):
        if fut.cancelled():
            continue
        outcome, err = _collect_completed_future(fut, abort_event)
        if err is None:
            results[fut_to_oid[fut]] = outcome  # type: ignore[assignment]
            continue
        if first_err is None:
            first_err = err
            _cancel_pending_futures(all_futures, exclude=fut)
    return results, first_err


def _execute_pending_stage1_parallel(
    pending: Sequence[Tuple[str, str, str]],
    *,
    owner_max_workers: int,
    abort_event: threading.Event,
    dispatch_one: Callable[..., Tuple[Optional[Any], Optional[Dict[str, Any]]]],
) -> Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]]:
    """Run pending Stage 1 owner dispatches in a bounded thread pool."""
    workers = min(owner_max_workers, len(pending))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        fut_to_oid = {
            pool.submit(_run_stage1_owner_task, abort_event, dispatch_one, oid, prompt, p_sha): oid
            for oid, prompt, p_sha in pending
        }
        try:
            batch_results, first_err = _drain_parallel_futures(fut_to_oid, abort_event)
        except BaseException:
            abort_event.set()
            _cancel_pending_futures(tuple(fut_to_oid))
            raise
    if first_err is not None:
        raise first_err
    return batch_results


def _dispatch_and_verify_owner(
    *,
    eval_argv: Sequence[str],
    prompt: str,
    prompt_sha: str,
    owner_id: str,
    stage: str,
    round_num: int,
    last_good_sha: str,
    session_db: str,
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    owner_retry_attempts: int,
    owner_retry_delay_seconds: float,
    fallback_eval_cmd: Optional[str],
    sleep_fn: Callable[[float], None],
    ra_mod: Any = _default_ra,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Dispatch, parse, and SQLite-verify one owner evaluation (thread-safe, Fail-Closed)."""
    raw_reply, dispatched_sid = ra_mod.dispatch_owner_eval_with_retry(
        eval_argv,
        prompt,
        max_attempts=owner_retry_attempts,
        fallback_eval_cmd=fallback_eval_cmd,
        retry_delay_seconds=owner_retry_delay_seconds,
        sleep_fn=sleep_fn,
    )
    parse_kw: Dict[str, Any] = {
        "expected_owner": owner_id,
        "expected_sha": last_good_sha,
        "expected_session_id": dispatched_sid,
        "require_expected_session_id": True,
    }
    if prompt_requires_eleven_questions(prompt):
        parse_kw["require_eleven_questions"] = True
    parsed, parse_reason = ra_mod.parse_owner_approval(raw_reply, **parse_kw)
    if parsed is not None:
        ok_os, verify_reason = verify_owner_session_fn(
            Path(session_db),
            dispatched_sid,
            last_good_sha,
            expected_owner=owner_id,
            expected_approval=parsed,
            comment_body=raw_reply,
            expected_prompt_sha256=prompt_sha,
        )
        if ok_os:
            return parsed, None
        return None, {
            "round": round_num,
            "source": "chatgpt_eval_cmd",
            "stage": stage,
            "owner": owner_id,
            "session_id": dispatched_sid,
            "phase": "sqlite_verify",
            "reason": verify_reason,
            "verdict": getattr(ra_mod, "VERDICT_UNKNOWN", _default_ra.VERDICT_UNKNOWN),
            "verdict_classification": getattr(
                ra_mod, "VERDICT_CLASSIFICATION_BUG", _default_ra.VERDICT_CLASSIFICATION_BUG
            ),
            "is_bug": True,
            "bug_code": "binding_protocol_error",
        }
    classify_bug_code = getattr(ra_mod, "classify_unknown_bug_code", _default_ra.classify_unknown_bug_code)
    return None, {
        "round": round_num,
        "source": "chatgpt_eval_cmd",
        "stage": stage,
        "owner": owner_id,
        "session_id": dispatched_sid,
        "phase": "parse",
        "reason": parse_reason,
        "verdict": getattr(ra_mod, "VERDICT_UNKNOWN", _default_ra.VERDICT_UNKNOWN),
        "verdict_classification": getattr(
            ra_mod, "VERDICT_CLASSIFICATION_BUG", _default_ra.VERDICT_CLASSIFICATION_BUG
        ),
        "is_bug": True,
        "bug_code": classify_bug_code(parse_reason),
    }


def eval_owner_via_cmd(
    *,
    eval_argv: Sequence[str],
    prompt: str,
    owner_id: str,
    stage: str,
    round_num: int,
    last_good_sha: str,
    session_db: str,
    forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    owner_retry_attempts: int = _default_ra.DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0,
    fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    ra_mod: Any = _default_ra,
    use_canonical_receipt_reuse: bool = False,
    repo: Optional[str] = None,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Reuse verified SQLite/receipt APPROVE if present, otherwise dispatch with bounded retry."""
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    reused = _try_reuse_owner_approval(
        session_db=session_db,
        last_good_sha=last_good_sha,
        owner_id=owner_id,
        prompt=prompt,
        prompt_sha=prompt_sha,
        forbidden_sessions=forbidden_sessions,
        verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        use_canonical_receipt_reuse=use_canonical_receipt_reuse,
        repo=repo,
    )
    if reused is not None:
        return reused, None
    return _dispatch_and_verify_owner(
        eval_argv=eval_argv,
        prompt=prompt,
        prompt_sha=prompt_sha,
        owner_id=owner_id,
        stage=stage,
        round_num=round_num,
        last_good_sha=last_good_sha,
        session_db=session_db,
        verify_owner_session_fn=verify_owner_session_fn,
        owner_retry_attempts=owner_retry_attempts,
        owner_retry_delay_seconds=owner_retry_delay_seconds,
        fallback_eval_cmd=fallback_eval_cmd,
        sleep_fn=sleep_fn,
        ra_mod=ra_mod,
    )


def dispatch_stage1_module_owners(
    *,
    owner_prompts: Sequence[Tuple[str, str]],
    eval_argv: Sequence[str],
    round_num: int,
    last_good_sha: str,
    session_db: str,
    base_forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    owner_max_workers: int = DEFAULT_OWNER_MAX_WORKERS,
    owner_retry_attempts: int = _default_ra.DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0,
    fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    ra_mod: Any = _default_ra,
    use_canonical_receipt_reuse: bool = False,
    base_sha: Optional[str] = None,
    domain_scope_fingerprints: Optional[Mapping[str, Optional[str]]] = None,
    chief_owner: str = "A",
    repo: Optional[str] = None,
    repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
) -> List[Tuple[str, Optional[Any], Optional[Dict[str, Any]]]]:
    """Check SQLite/receipt resume sequentially, then dispatch remaining Stage 1 owners concurrently."""
    results, pending = _partition_stage1_owners(
        owner_prompts=owner_prompts,
        last_good_sha=last_good_sha,
        session_db=session_db,
        base_forbidden_sessions=base_forbidden_sessions,
        verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        use_canonical_receipt_reuse=use_canonical_receipt_reuse,
        base_sha=base_sha,
        domain_scope_fingerprints=domain_scope_fingerprints,
        chief_owner=chief_owner,
        repo=repo,
        repo_root=repo_root,
        owners_cfg=owners_cfg,
        pr_head_shas=pr_head_shas,
        expected_pr_numbers=expected_pr_numbers,
        batch_raw_diff_entries=batch_raw_diff_entries,
    )
    abort_event = threading.Event()
    dispatch_one = partial(
        _dispatch_and_verify_owner,
        eval_argv=eval_argv,
        stage="module",
        round_num=round_num,
        last_good_sha=last_good_sha,
        session_db=session_db,
        verify_owner_session_fn=verify_owner_session_fn,
        owner_retry_attempts=owner_retry_attempts,
        owner_retry_delay_seconds=owner_retry_delay_seconds,
        fallback_eval_cmd=fallback_eval_cmd,
        sleep_fn=sleep_fn,
        ra_mod=ra_mod,
    )
    if len(pending) > 1 and owner_max_workers > 1:
        results.update(
            _execute_pending_stage1_parallel(
                pending,
                owner_max_workers=owner_max_workers,
                abort_event=abort_event,
                dispatch_one=dispatch_one,
            )
        )
    else:
        for oid, prompt, p_sha in pending:
            results[oid] = _run_stage1_owner_task(abort_event, dispatch_one, oid, prompt, p_sha)

    return [(oid, results[oid][0], results[oid][1]) for oid, _ in owner_prompts]
