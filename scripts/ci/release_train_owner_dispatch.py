"""Owner evaluation dispatch helpers: per-owner transient retry, fallback, and Stage 1 parallel dispatch."""
from __future__ import annotations

import hashlib
import inspect
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as _default_ra
from release_train_evidence import (
    _owner_prompt_matches,
    find_verified_owner_session_in_sqlite as _default_find_owner_session,
)
from release_train_owner_state import (
    OwnerScopeContext,
    find_reusable_owner_approval_in_receipts,
)

DEFAULT_OWNER_MAX_WORKERS = 4


def _call_dispatch_with_optional_env(
    ra_mod: Any,
    eval_argv: Sequence[str],
    prompt: str,
    *,
    max_attempts: int,
    fallback_eval_cmd: Optional[str],
    retry_delay_seconds: float,
    sleep_fn: Callable[[float], None],
    extra_env: Optional[Mapping[str, str]] = None,
) -> Tuple[str, str]:
    fn = ra_mod.dispatch_owner_eval_with_retry
    kwargs: Dict[str, Any] = {
        "max_attempts": max_attempts,
        "fallback_eval_cmd": fallback_eval_cmd,
        "retry_delay_seconds": retry_delay_seconds,
        "sleep_fn": sleep_fn,
    }
    if extra_env:
        try:
            params = inspect.signature(fn).parameters
            if "extra_env" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
                kwargs["extra_env"] = extra_env
        except (TypeError, ValueError):
            pass
    return fn(eval_argv, prompt, **kwargs)


def _try_state_reuse_from_receipts(
    *,
    session_db: str,
    last_good_sha: str,
    owner_id: str,
    prompt: str,
    forbidden_sessions: Sequence[str],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    scope_context: Optional[OwnerScopeContext],
    chief_owner: str = "A",
) -> Tuple[Optional[Any], str]:
    # Respect custom injected lookup doubles in unit tests unless using real SQLite lookup.
    is_default_finder = (
        find_verified_owner_session_fn is _default_find_owner_session
        or (
            getattr(find_verified_owner_session_fn, "__name__", "") == "find_verified_owner_session_in_sqlite"
            and getattr(find_verified_owner_session_fn, "__module__", "").endswith("release_train_evidence")
        )
    )
    if not is_default_finder:
        return None, ""
    hit = find_reusable_owner_approval_in_receipts(
        Path(session_db),
        release_sha=last_good_sha,
        expected_owner=owner_id,
        expected_prompt=prompt,
        owner_prompt_matcher=_owner_prompt_matches,
        forbidden_sessions=list(forbidden_sessions),
        scope_context=scope_context,
        chief_owner=chief_owner,
    )
    if hit is None:
        return None, ""
    return hit[0], hit[1]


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
    scope_context: Optional[OwnerScopeContext] = None,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Dispatch, parse, and SQLite-verify one owner evaluation (thread-safe, Fail-Closed)."""
    extra_env = scope_context.to_dispatch_env() if scope_context is not None else None
    raw_reply, dispatched_sid = _call_dispatch_with_optional_env(
        ra_mod,
        eval_argv,
        prompt,
        max_attempts=owner_retry_attempts,
        fallback_eval_cmd=fallback_eval_cmd,
        retry_delay_seconds=owner_retry_delay_seconds,
        sleep_fn=sleep_fn,
        extra_env=extra_env,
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
    scope_context: Optional[OwnerScopeContext] = None,
    chief_owner: str = "A",
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Reuse verified SQLite/receipt APPROVE if present, otherwise dispatch with bounded retry."""
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    reused = find_verified_owner_session_fn(
        Path(session_db),
        last_good_sha,
        expected_owner=owner_id,
        expected_prompt_sha256=prompt_sha,
        forbidden_sessions=list(forbidden_sessions),
        verify_owner_session_fn=verify_owner_session_fn,
    )
    reuse_via = "sqlite_exact"
    if reused is None:
        reused, reuse_via = _try_state_reuse_from_receipts(
            session_db=session_db,
            last_good_sha=last_good_sha,
            owner_id=owner_id,
            prompt=prompt,
            forbidden_sessions=forbidden_sessions,
            find_verified_owner_session_fn=find_verified_owner_session_fn,
            scope_context=None if stage == "chief" else scope_context,
            chief_owner=chief_owner,
        )
    if reused is not None and reused.verdict == "APPROVE":
        print(
            f"[release-train] reused verified Owner {owner_id} APPROVE from SQLite ({reuse_via}, "
            f"sha={last_good_sha[:12]}, session={reused.session_id})",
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
        scope_context=scope_context,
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
    owner_scope_contexts: Optional[Mapping[str, OwnerScopeContext]] = None,
    chief_owner: str = "A",
) -> List[Tuple[str, Optional[Any], Optional[Dict[str, Any]]]]:
    """Check SQLite/receipt resume sequentially, then dispatch remaining Stage 1 owners concurrently."""
    results: Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]] = {}
    active_forbidden = list(base_forbidden_sessions)
    pending: List[Tuple[str, str, str]] = []
    scope_map = owner_scope_contexts or {}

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
        reuse_via = "sqlite_exact"
        if reused is None:
            reused, reuse_via = _try_state_reuse_from_receipts(
                session_db=session_db,
                last_good_sha=last_good_sha,
                owner_id=oid,
                prompt=prompt,
                forbidden_sessions=active_forbidden,
                find_verified_owner_session_fn=find_verified_owner_session_fn,
                scope_context=scope_map.get(oid),
                chief_owner=chief_owner,
            )
        if reused is not None and reused.verdict == "APPROVE":
            print(
                f"[release-train] reused verified Owner {oid} APPROVE from SQLite ({reuse_via}, "
                f"sha={last_good_sha[:12]}, session={reused.session_id})",
                file=sys.stderr,
            )
            results[oid] = (reused, None)
            active_forbidden.append(reused.session_id)
        else:
            pending.append((oid, prompt, prompt_sha))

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
                scope_context=scope_map.get(oid),
            )
        except BaseException:
            abort_event.set()
            raise

    if len(pending) > 1 and owner_max_workers > 1:
        workers = min(owner_max_workers, len(pending))
        first_err: Optional[Exception] = None
        with ThreadPoolExecutor(max_workers=workers) as pool:
            fut_to_oid = {
                pool.submit(_run_one, oid, prompt, p_sha): oid
                for oid, prompt, p_sha in pending
            }
            try:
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
                            for other in fut_to_oid:
                                if other is not fut:
                                    other.cancel()
            except BaseException:
                abort_event.set()
                for other in fut_to_oid:
                    other.cancel()
                raise
        if first_err is not None:
            raise first_err
    else:
        for oid, prompt, p_sha in pending:
            results[oid] = _run_one(oid, prompt, p_sha)

    return [(oid, results[oid][0], results[oid][1]) for oid, _ in owner_prompts]
