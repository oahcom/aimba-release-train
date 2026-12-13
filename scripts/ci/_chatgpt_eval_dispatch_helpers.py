"""Private stdlib-only helpers for chatgpt_eval_dispatch pagination and retryable dispatch."""
from __future__ import annotations

import sys
import uuid
from typing import Any, Callable, Tuple


def _validate_next_offset(
    conversation_id: str,
    msg_id: Any,
    next_offset: Any,
    last_offset: int,
    page_start: int,
    piece_len: int,
    pages_fetched: int,
    max_pagination_pages: int,
) -> int:
    if (
        not msg_id
        or not isinstance(next_offset, int)
        or isinstance(next_offset, bool)
        or next_offset <= last_offset
    ):
        raise RuntimeError(
            f"Incomplete paginated reply for {conversation_id}: "
            f"invalid/non-advancing next_content_offset={next_offset!r} "
            f"(last={last_offset})"
        )
    expected_offset = page_start + piece_len
    if next_offset != expected_offset:
        raise RuntimeError(
            f"Incomplete paginated reply for {conversation_id}: "
            f"non-contiguous content offset: "
            f"next_content_offset={next_offset}, "
            f"expected_offset={expected_offset}, "
            f"page_start={page_start}, chunk_length={piece_len}"
        )
    if pages_fetched >= max_pagination_pages:
        raise RuntimeError(
            f"Incomplete paginated reply for {conversation_id}: "
            f"exceeded MAX_PAGINATION_PAGES={max_pagination_pages}"
        )
    return next_offset


def _fetch_paginated_chunk(
    client: Any,
    conversation_id: str,
    msg_id: Any,
    next_offset: int,
    *,
    principal_id: str,
    tenant_id: str,
) -> Tuple[dict[str, Any], str]:
    page = client.read_session(
        principal_id=principal_id,
        tenant_id=tenant_id,
        conversation_id=conversation_id,
        limit=1,
        message_id=msg_id,
        content_offset=next_offset,
    )
    p_msgs = page.get("messages") or []
    if not p_msgs:
        raise RuntimeError(
            f"Incomplete paginated reply for {conversation_id}: "
            f"empty page at content_offset={next_offset}"
        )
    target = p_msgs[0]
    piece = str(target.get("content") or target.get("text") or "")
    if not piece:
        raise RuntimeError(
            f"Incomplete paginated reply for {conversation_id}: "
            f"empty content chunk at content_offset={next_offset}"
        )
    return target, piece


def read_full_last_assistant_message(
    client: Any,
    conversation_id: str,
    *,
    principal_id: str,
    tenant_id: str,
    max_pagination_pages: int,
) -> str:
    first = client.read_session(
        principal_id=principal_id,
        tenant_id=tenant_id,
        conversation_id=conversation_id,
        limit=10,
    )
    messages = first.get("messages") or []
    target = next((m for m in reversed(messages) if str(m.get("role") or "").lower() == "assistant"), None)
    if not target:
        raise RuntimeError(f"No assistant message harvested for {conversation_id}")

    piece = str(target.get("content") or target.get("text") or "")
    chunks = [piece]
    msg_id = target.get("message_id")
    last_offset = 0
    page_start = 0
    pages_fetched = 0
    next_offset = target.get("next_content_offset")

    while bool(target.get("content_truncated") or target.get("truncated")):
        valid_offset = _validate_next_offset(
            conversation_id, msg_id, next_offset, last_offset, page_start, len(piece),
            pages_fetched, max_pagination_pages,
        )
        pages_fetched += 1
        last_offset = valid_offset
        page_start = valid_offset
        target, piece = _fetch_paginated_chunk(
            client, conversation_id, msg_id, valid_offset,
            principal_id=principal_id, tenant_id=tenant_id,
        )
        chunks.append(piece)
        next_offset = target.get("next_content_offset")

    return "".join(chunks)


def run_with_retryable_backoff(
    op_label: str,
    fn: Callable[[], Any],
    *,
    retryable_retries: int,
    retryable_backoff_seconds: float | None,
    retryable_exc_cls: type[BaseException],
    compute_delay_fn: Callable[[int, float | None, float | None], float],
    sleep_fn: Callable[[float], None],
) -> Any:
    for retry_idx in range(retryable_retries + 1):
        try:
            return fn()
        except retryable_exc_cls as exc:
            if retry_idx >= retryable_retries:
                raise RuntimeError(
                    f"so-mcp {op_label} failed after {retry_idx + 1} attempt(s) "
                    f"due to retryable {getattr(exc, 'code', None) or 'TRANSIENT'}: {exc}"
                ) from exc
            delay = compute_delay_fn(retry_idx, getattr(exc, "retry_after", None), retryable_backoff_seconds)
            print(
                f"chatgpt_eval_dispatch: retryable {getattr(exc, 'code', None) or 'TRANSIENT'} on {op_label} "
                f"(attempt {retry_idx + 1}/{retryable_retries + 1}); "
                f"sleeping {delay:.1f}s before retry",
                file=sys.stderr,
            )
            if delay > 0:
                sleep_fn(delay)
    raise RuntimeError(f"so-mcp {op_label} exhausted retryable retries unexpectedly")


def create_and_resolve_session(
    client: Any,
    selected_account: str,
    *,
    principal_id: str,
    tenant_id: str,
    create_timeout: int,
    run_retryable_fn: Callable[[str, Callable[[], Any]], Any],
    poll_job_fn: Callable[..., dict[str, Any]],
    sleep_fn: Callable[[float], None],
) -> Tuple[str, str]:
    def _create_once() -> dict[str, Any]:
        c_sub = client.enqueue(
            principal_id=principal_id,
            tenant_id=tenant_id,
            operation="session.create",
            arguments={"account": selected_account, "prompt": "ping", "work_item_id": None},
            idempotency_key=str(uuid.uuid4()),
        )
        return poll_job_fn(client, c_sub["job_id"], timeout_seconds=create_timeout, sleep_fn=sleep_fn)

    c_job = run_retryable_fn("session.create", _create_once)
    c_res = c_job.get("result") or {}
    cid = str(c_res.get("conversation_id") or c_job.get("conversation_id") or "").strip()
    resolved_acct = str(c_res.get("account") or c_job.get("resolved_account") or "").strip()
    acct = resolved_acct if (resolved_acct and resolved_acct.lower() != "unknown") else selected_account
    if not cid:
        raise RuntimeError(f"session.create succeeded without conversation_id: {c_job}")
    return cid, acct


def send_and_harvest_reply(
    client: Any,
    cid: str,
    send_account: str,
    prompt: str,
    *,
    principal_id: str,
    tenant_id: str,
    send_timeout: int,
    run_retryable_fn: Callable[[str, Callable[[], Any]], Any],
    poll_job_fn: Callable[..., dict[str, Any]],
    read_reply_fn: Callable[[Any, str], str],
    sleep_fn: Callable[[float], None],
) -> str:
    def _send_once() -> dict[str, Any]:
        s_sub = client.enqueue(
            principal_id=principal_id,
            tenant_id=tenant_id,
            operation="session.send",
            arguments={
                "account": send_account,
                "conversation_id": cid,
                "prompt": prompt,
            },
            idempotency_key=str(uuid.uuid4()),
        )
        return poll_job_fn(client, s_sub["job_id"], timeout_seconds=send_timeout, sleep_fn=sleep_fn)

    run_retryable_fn("session.send", _send_once)
    return read_reply_fn(client, cid)
