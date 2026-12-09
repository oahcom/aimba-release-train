"""Owner evaluation dispatch helpers: per-owner transient retry, fallback, and Stage 1 parallel dispatch."""
from __future__ import annotations

import hashlib
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_mod = sys.modules.setdefault("release_train_owner_dispatch", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_owner_dispatch") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_owner_dispatch"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_train_owner_dispatch"):
        _scripts_ci_pkg.release_train_owner_dispatch = sys.modules["scripts.ci.release_train_owner_dispatch"]

import release_approval as _default_ra

DEFAULT_OWNER_MAX_WORKERS = 4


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
    parsed, parse_reason = ra_mod.parse_owner_approval(
        raw_reply,
        expected_owner=owner_id,
        expected_sha=last_good_sha,
        expected_session_id=dispatched_sid,
        require_expected_session_id=True,
    )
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
        }
    return None, {
        "round": round_num,
        "source": "chatgpt_eval_cmd",
        "stage": stage,
        "owner": owner_id,
        "session_id": dispatched_sid,
        "phase": "parse",
        "reason": parse_reason,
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
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Reuse verified SQLite APPROVE if present, otherwise dispatch with bounded retry."""
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    reused = find_verified_owner_session_fn(
        Path(session_db),
        last_good_sha,
        expected_owner=owner_id,
        expected_prompt_sha256=prompt_sha,
        forbidden_sessions=list(forbidden_sessions),
        verify_owner_session_fn=verify_owner_session_fn,
    )
    if reused is not None and reused.verdict == "APPROVE":
        print(
            f"[release-train] reused verified Owner {owner_id} APPROVE from SQLite "
            f"(sha={last_good_sha[:12]}, session={reused.session_id})",
            file=sys.stderr,
        )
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


def _reuse_stage1_from_sqlite(
    owner_prompts: Sequence[Tuple[str, str]],
    *,
    session_db: str,
    last_good_sha: str,
    base_forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
) -> Tuple[Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]], List[Tuple[str, str, str]]]:
    results: Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]] = {}
    active_forbidden = list(base_forbidden_sessions)
    pending: List[Tuple[str, str, str]] = []
    for oid, prompt in owner_prompts:
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        reused = find_verified_owner_session_fn(
            Path(session_db),
            last_good_sha,
            expected_owner=oid,
            expected_prompt_sha256=prompt_sha,
            forbidden_sessions=list(active_forbidden),
            verify_owner_session_fn=verify_owner_session_fn,
        )
        if reused is not None and reused.verdict == "APPROVE":
            print(
                f"[release-train] reused verified Owner {oid} APPROVE from SQLite "
                f"(sha={last_good_sha[:12]}, session={reused.session_id})",
                file=sys.stderr,
            )
            results[oid] = (reused, None)
            active_forbidden.append(reused.session_id)
        else:
            pending.append((oid, prompt, prompt_sha))
    return results, pending


def _cancel_other_futures(fut_to_oid: Dict[Any, str], skip: Any = None) -> None:
    for other in fut_to_oid:
        if other is not skip:
            other.cancel()


def _collect_stage1_futures(
    fut_to_oid: Dict[Any, str],
    results: Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]],
    abort_event: threading.Event,
) -> Optional[Exception]:
    first_err: Optional[Exception] = None
    for fut in as_completed(fut_to_oid):
        oid = fut_to_oid[fut]
        if fut.cancelled():
            continue
        try:
            results[oid] = fut.result()
        except Exception as exc:
            abort_event.set()
            if first_err is None:
                first_err = exc
                _cancel_other_futures(fut_to_oid, skip=fut)
    return first_err


def _dispatch_pending_concurrent(
    pending: Sequence[Tuple[str, str, str]],
    run_one: Callable[[str, str, str], Tuple[Optional[Any], Optional[Dict[str, Any]]]],
    results: Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]],
    abort_event: threading.Event,
    owner_max_workers: int,
) -> None:
    workers = min(owner_max_workers, len(pending))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        fut_to_oid = {
            pool.submit(run_one, oid, prompt, p_sha): oid
            for oid, prompt, p_sha in pending
        }
        try:
            first_err = _collect_stage1_futures(fut_to_oid, results, abort_event)
        except BaseException:
            abort_event.set()
            _cancel_other_futures(fut_to_oid)
            raise
    if first_err is not None:
        raise first_err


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
) -> List[Tuple[str, Optional[Any], Optional[Dict[str, Any]]]]:
    """Check SQLite resume sequentially, then dispatch remaining Stage 1 owners concurrently."""
    results, pending = _reuse_stage1_from_sqlite(
        owner_prompts,
        session_db=session_db,
        last_good_sha=last_good_sha,
        base_forbidden_sessions=base_forbidden_sessions,
        verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
    )
    abort_event = threading.Event()

    def _run_one(oid: str, prompt: str, prompt_sha: str) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
        if abort_event.is_set():
            return None, None
        try:
            return _dispatch_and_verify_owner(
                eval_argv=eval_argv,
                prompt=prompt,
                prompt_sha=prompt_sha,
                owner_id=oid,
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
        except BaseException:
            abort_event.set()
            raise

    if len(pending) > 1 and owner_max_workers > 1:
        _dispatch_pending_concurrent(pending, _run_one, results, abort_event, owner_max_workers)
    else:
        for oid, prompt, p_sha in pending:
            results[oid] = _run_one(oid, prompt, p_sha)

    return [(oid, results[oid][0], results[oid][1]) for oid, _ in owner_prompts]
