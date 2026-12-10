#!/usr/bin/env python3
"""Stateless cold-start ChatGPT dispatcher via local so-mcp job queue.

Reads an Owner review prompt from stdin, verifies baseline digest freshness and
main HEAD SHA (Fail-Closed), drops privileges to so-mcp, delegates account
selection and failover natively to so-mcp via ``account="auto"`` (unless an
explicit non-``auto`` ``AIMBA_OWNER_ACCOUNT`` override is configured), enqueues
two-step cold-start ``session.create`` (ping) + ``session.send`` into
``/var/lib/so-mcp/work-items.sqlite3`` for ``so-mcp-worker.service`` with
bounded ``OUTCOME_UNKNOWN`` fresh-session retries, waits for completion,
paginates the full assistant reply (Fail-Closed), and prints the harvested
reply text to stdout with ``verified_conversation_id`` on stderr.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import sys
import time
import uuid
from pathlib import Path

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_hardening import (
    DEFAULT_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS,
    DEFAULT_SO_MCP_READYZ_TIMEOUT_SECONDS,
    check_so_mcp_readyz,
    classify_so_mcp_rate_limit,
)

DB_PATH = Path("/var/lib/so-mcp/work-items.sqlite3")
SO_MCP_ROOT = "/srv/chatgpt-session-ops"
TARGET_USER = "so-mcp"
PRINCIPAL_ID = "aimba-release-train"
TENANT_ID = "aimba"
DEFAULT_ACCOUNT = "auto"
_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_PAGINATION_PAGES = 64
DEFAULT_BASELINE_DIGEST_PATH = "/var/lib/aimba/baseline_digest.md"
DEFAULT_OUTCOME_UNKNOWN_RETRIES = 2
MAX_OUTCOME_UNKNOWN_RETRIES = 5
DEFAULT_OUTCOME_UNKNOWN_BACKOFF_SECONDS = 5.0
DEFAULT_RATE_LIMIT_RETRIES = 2
NON_TERMINAL_JOB_STATUSES = frozenset({"queued", "running", "pending"})


class _OutcomeUnknownError(RuntimeError):
    """Raised when a so-mcp job fails with error code OUTCOME_UNKNOWN."""


class _SoMcpRateLimitError(RuntimeError):
    """Raised when so-mcp reports rate-limiting or account cooldown."""

    def __init__(self, message: str, *, error_code: str = "", retry_after_seconds: float | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.retry_after_seconds = retry_after_seconds


def _resolve_baseline_digest_path(env: dict[str, str]) -> Path:
    raw_digest_path = (env.get("AIMBA_BASELINE_DIGEST_PATH") or "").strip()
    return Path(raw_digest_path) if raw_digest_path else Path(DEFAULT_BASELINE_DIGEST_PATH)


def _verify_baseline_digest(env: dict[str, str], *, require_expected_sha: bool = True) -> int:
    digest_path = _resolve_baseline_digest_path(env)
    raw_max_age = (env.get("AIMBA_BASELINE_MAX_AGE_SECONDS") or "3600").strip()
    try:
        max_age = int(raw_max_age)
        if max_age <= 0:
            raise ValueError("must be positive")
    except ValueError as exc:
        print(
            f"chatgpt_eval_dispatch: Fail-Closed invalid AIMBA_BASELINE_MAX_AGE_SECONDS={raw_max_age!r}: {exc}",
            file=sys.stderr,
        )
        return 6
    # Missing or 0-byte file must always exit 4 (Fail-Closed).
    if not digest_path.is_file() or digest_path.stat().st_size == 0:
        print(f"chatgpt_eval_dispatch: Fail-Closed missing/empty baseline digest at {digest_path}", file=sys.stderr)
        return 4
    age = time.time() - digest_path.stat().st_mtime
    if age > max_age:
        print(f"chatgpt_eval_dispatch: Fail-Closed stale baseline digest ({int(age)}s > {max_age}s)", file=sys.stderr)
        return 5
    try:
        parsed_digest = json.loads(digest_path.read_text(encoding="utf-8"))
        if not isinstance(parsed_digest, dict):
            raise ValueError("baseline digest JSON must be an object")
        for req_key in ("head_sha", "required_contexts", "architecture_red_lines"):
            if req_key not in parsed_digest:
                raise ValueError(f"missing key {req_key}")
    except Exception as exc:
        print(f"chatgpt_eval_dispatch: Fail-Closed invalid baseline digest JSON: {exc}", file=sys.stderr)
        return 6

    digest_sha = str(parsed_digest.get("head_sha") or "").strip()
    if not _FULL_SHA_RE.match(digest_sha):
        print(
            f"chatgpt_eval_dispatch: Fail-Closed baseline head_sha invalid ({digest_sha[:12]})",
            file=sys.stderr,
        )
        return 7
    if not require_expected_sha:
        return 0
    expected_sha = (env.get("AIMBA_EXPECTED_MAIN_SHA") or "").strip()
    if (
        not _FULL_SHA_RE.match(expected_sha)
        or digest_sha != expected_sha
    ):
        print(
            f"chatgpt_eval_dispatch: Fail-Closed baseline head_sha invalid/mismatch ({digest_sha[:12]} != {expected_sha[:12]})",
            file=sys.stderr,
        )
        return 7
    return 0


def _drop_privs() -> None:
    pw = pwd.getpwnam(TARGET_USER)
    if pw.pw_uid == 0 or pw.pw_gid == 0:
        raise PermissionError(
            f"chatgpt_eval_dispatch: Fail-Closed {TARGET_USER} must have non-root uid/gid"
        )
    if os.geteuid() == 0:
        os.initgroups(TARGET_USER, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)

    uids = os.getresuid()
    gids = os.getresgid()
    allowed_gids = set(os.getgrouplist(TARGET_USER, pw.pw_gid)) - {0}
    supplementary_gids = set(os.getgroups())
    if (
        uids != (pw.pw_uid, pw.pw_uid, pw.pw_uid)
        or gids != (pw.pw_gid, pw.pw_gid, pw.pw_gid)
        or 0 in supplementary_gids
        or not supplementary_gids.issubset(allowed_gids)
    ):
        raise PermissionError(
            f"chatgpt_eval_dispatch: Fail-Closed unexpected identity "
            f"(uids={uids}, gids={gids}, supplementary_gids={sorted(supplementary_gids)}, "
            f"expected {TARGET_USER} uid={pw.pw_uid} gid={pw.pw_gid})"
        )
    os.environ["HOME"] = pw.pw_dir
    os.environ["USER"] = TARGET_USER


def _resolve_account(env: dict[str, str]) -> str:
    """Delegate account routing to so-mcp's native ``account="auto"`` by default.

    Only returns a pinned account when an operator explicitly sets a non-``auto``
    ``AIMBA_OWNER_ACCOUNT`` override.
    """
    override = (env.get("AIMBA_OWNER_ACCOUNT") or "").strip()
    if override and override.lower() != DEFAULT_ACCOUNT:
        return override
    return DEFAULT_ACCOUNT


def _resolve_outcome_unknown_retries(env: dict[str, str]) -> int:
    raw = (env.get("AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES") or "").strip()
    if not raw:
        return DEFAULT_OUTCOME_UNKNOWN_RETRIES
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"Invalid AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES={raw!r}: "
            f"must be an integer in [0, {MAX_OUTCOME_UNKNOWN_RETRIES}]"
        ) from exc
    if parsed < 0 or parsed > MAX_OUTCOME_UNKNOWN_RETRIES:
        raise ValueError(
            f"Invalid AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES={parsed}: "
            f"must be in [0, {MAX_OUTCOME_UNKNOWN_RETRIES}]"
        )
    return parsed


def _poll_job(client, job_id: str, timeout_seconds: int = 1800, sleep_fn=time.sleep) -> dict:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        job = client.get_job(
            principal_id=PRINCIPAL_ID,
            tenant_id=TENANT_ID,
            job_id=job_id,
        )
        if not isinstance(job, dict):
            raise RuntimeError(
                f"so-mcp job {job_id} returned invalid payload type {type(job).__name__} (Fail-Closed)"
            )
        status = str(job.get("status") or "").strip().lower()
        if status == "succeeded":
            return job
        if status == "failed":
            err = job.get("error")
            err_code = str(err.get("code") or "") if isinstance(err, dict) else ""
            detail = json.dumps(err or job, ensure_ascii=False)[:600]
            if err_code == "OUTCOME_UNKNOWN":
                raise _OutcomeUnknownError(f"so-mcp job {job_id} failed: {detail}")
            is_rl, retry_after = classify_so_mcp_rate_limit(err_code, detail, err)
            if is_rl:
                raise _SoMcpRateLimitError(
                    f"so-mcp job {job_id} rate-limited: {detail}",
                    error_code=err_code or "RATE_LIMITED",
                    retry_after_seconds=retry_after,
                )
            raise RuntimeError(f"so-mcp job {job_id} failed: {detail}")
        if status in NON_TERMINAL_JOB_STATUSES:
            sleep_fn(2.0)
            continue
        detail = json.dumps(job, ensure_ascii=False)[:600]
        raise RuntimeError(
            f"so-mcp job {job_id} entered unexpected terminal/unknown status {status!r}: {detail}"
        )
    raise RuntimeError(f"so-mcp job {job_id} timed out after {timeout_seconds}s")


def _read_full_last_assistant_message(client, conversation_id: str) -> str:
    first = client.read_session(
        principal_id=PRINCIPAL_ID,
        tenant_id=TENANT_ID,
        conversation_id=conversation_id,
        limit=10,
    )
    messages = first.get("messages") or []
    target = None
    for msg in reversed(messages):
        if str(msg.get("role") or "").lower() == "assistant":
            target = msg
            break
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

        expected_offset = page_start + len(piece)
        if next_offset != expected_offset:
            raise RuntimeError(
                f"Incomplete paginated reply for {conversation_id}: "
                f"non-contiguous content offset: "
                f"next_content_offset={next_offset}, "
                f"expected_offset={expected_offset}, "
                f"page_start={page_start}, chunk_length={len(piece)}"
            )

        if pages_fetched >= MAX_PAGINATION_PAGES:
            raise RuntimeError(
                f"Incomplete paginated reply for {conversation_id}: "
                f"exceeded MAX_PAGINATION_PAGES={MAX_PAGINATION_PAGES}"
            )

        pages_fetched += 1
        last_offset = next_offset
        page_start = next_offset

        page = client.read_session(
            principal_id=PRINCIPAL_ID,
            tenant_id=TENANT_ID,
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

        chunks.append(piece)
        next_offset = target.get("next_content_offset")

    return "".join(chunks)


def _resolve_or_create_session(
    client,
    *,
    selected_account: str,
    fixed_cid: str,
    create_timeout: int,
    sleep_fn,
) -> tuple[str, str]:
    if fixed_cid:
        return fixed_cid, selected_account
    c_sub = client.enqueue(
        principal_id=PRINCIPAL_ID,
        tenant_id=TENANT_ID,
        operation="session.create",
        arguments={"account": selected_account, "prompt": "ping", "work_item_id": None},
        idempotency_key=str(uuid.uuid4()),
    )
    c_job = _poll_job(client, c_sub["job_id"], timeout_seconds=create_timeout, sleep_fn=sleep_fn)
    c_res = c_job.get("result") or {}
    cid = str(c_res.get("conversation_id") or c_job.get("conversation_id") or "").strip()
    resolved_acct = str(c_res.get("account") or c_job.get("resolved_account") or "").strip()
    acct = resolved_acct if (resolved_acct and resolved_acct.lower() != "unknown") else selected_account
    if not cid:
        raise RuntimeError(f"session.create succeeded without conversation_id: {c_job}")
    return cid, acct


def _send_and_read_reply(
    client,
    *,
    cid: str,
    send_account: str,
    prompt: str,
    send_timeout: int,
    sleep_fn,
) -> str:
    s_sub = client.enqueue(
        principal_id=PRINCIPAL_ID,
        tenant_id=TENANT_ID,
        operation="session.send",
        arguments={
            "account": send_account,
            "conversation_id": cid,
            "prompt": prompt,
        },
        idempotency_key=str(uuid.uuid4()),
    )
    _poll_job(client, s_sub["job_id"], timeout_seconds=send_timeout, sleep_fn=sleep_fn)
    return _read_full_last_assistant_message(client, cid)


def _handle_rate_limit_backoff(
    exc: _SoMcpRateLimitError,
    *,
    rl_retries_used: int,
    attempt: int,
    effective_retries: int,
    max_cooldown_wait: float,
    backoff: float,
    sleep_fn,
) -> int:
    wait = exc.retry_after_seconds
    if wait is not None and wait > max_cooldown_wait:
        raise _SoMcpRateLimitError(
            f"Fail-Closed so-mcp cooldown ({wait:.1f}s > max_wait={max_cooldown_wait:.1f}s): {exc}",
            error_code=exc.error_code,
            retry_after_seconds=wait,
        ) from exc
    if rl_retries_used >= DEFAULT_RATE_LIMIT_RETRIES or attempt >= effective_retries:
        raise
    rl_retries_used += 1
    delay = min(max_cooldown_wait, wait if wait is not None else backoff * rl_retries_used)
    print(
        f"chatgpt_eval_dispatch: rate-limited ({exc.error_code}); "
        f"bounded backoff {delay:.1f}s (retry {rl_retries_used}/{DEFAULT_RATE_LIMIT_RETRIES})",
        file=sys.stderr,
    )
    if delay > 0:
        sleep_fn(delay)
    return rl_retries_used


def _dispatch_with_retry(
    client,
    prompt: str,
    *,
    env: dict[str, str],
    create_timeout: int,
    send_timeout: int,
    reuse_session_id: str | None = None,
    allow_new_session_on_retry: bool = False,
    max_retries: int | None = None,
    backoff_seconds: float | None = None,
    sleep_fn=time.sleep,
) -> tuple[str, str, str]:
    retries = (
        _resolve_outcome_unknown_retries(env)
        if max_retries is None
        else max(0, min(int(max_retries), MAX_OUTCOME_UNKNOWN_RETRIES))
    )
    backoff = (
        DEFAULT_OUTCOME_UNKNOWN_BACKOFF_SECONDS
        if backoff_seconds is None
        else max(0.0, float(backoff_seconds))
    )
    raw_max_cd = (env.get("AIMBA_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS") or "").strip()
    max_cooldown_wait = (
        float(raw_max_cd) if raw_max_cd else DEFAULT_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS
    )
    rl_retries_used = 0
    fixed_cid = (reuse_session_id or "").strip()
    can_retry_new_session = (not fixed_cid) or allow_new_session_on_retry
    effective_retries = retries if can_retry_new_session else 0

    for attempt in range(effective_retries + 1):
        selected_account = _resolve_account(env) if attempt == 0 else DEFAULT_ACCOUNT
        acct = selected_account
        try:
            cid, acct = _resolve_or_create_session(
                client,
                selected_account=selected_account,
                fixed_cid=fixed_cid if attempt == 0 else "",
                create_timeout=create_timeout,
                sleep_fn=sleep_fn,
            )
            send_account = acct if (acct and acct.lower() != "unknown") else selected_account
            reply_text = _send_and_read_reply(
                client,
                cid=cid,
                send_account=send_account,
                prompt=prompt,
                send_timeout=send_timeout,
                sleep_fn=sleep_fn,
            )
            return cid, acct, reply_text
        except _OutcomeUnknownError as exc:
            if attempt >= effective_retries:
                raise RuntimeError(
                    f"so-mcp dispatch failed after {attempt + 1} attempt(s) due to OUTCOME_UNKNOWN: {exc}"
                ) from exc
            print(
                f"chatgpt_eval_dispatch: OUTCOME_UNKNOWN on attempt {attempt + 1}/{effective_retries + 1} "
                f"(account={acct}); retrying with fresh session",
                file=sys.stderr,
            )
            if backoff > 0:
                sleep_fn(backoff * (attempt + 1))
        except _SoMcpRateLimitError as exc:
            rl_retries_used = _handle_rate_limit_backoff(
                exc,
                rl_retries_used=rl_retries_used,
                attempt=attempt,
                effective_retries=effective_retries,
                max_cooldown_wait=max_cooldown_wait,
                backoff=backoff,
                sleep_fn=sleep_fn,
            )

    raise RuntimeError("so-mcp dispatch exhausted retries unexpectedly")


def main() -> int:
    prompt = sys.stdin.read()
    if not prompt.strip():
        print("chatgpt_eval_dispatch: empty prompt on stdin", file=sys.stderr)
        return 2

    rc = _verify_baseline_digest(dict(os.environ))
    if rc != 0:
        return rc
    readyz_url = (os.environ.get("AIMBA_SO_MCP_READYZ_URL") or "").strip()
    if readyz_url:
        try:
            raw_to = (os.environ.get("AIMBA_SO_MCP_READYZ_TIMEOUT_SECONDS") or "").strip()
            timeout_s = float(raw_to) if raw_to else DEFAULT_SO_MCP_READYZ_TIMEOUT_SECONDS
            check_so_mcp_readyz(readyz_url, timeout_seconds=timeout_s)
        except Exception as exc:
            print(f"chatgpt_eval_dispatch: {exc}", file=sys.stderr)
            return 8

    os.environ.pop("GH_TOKEN", None)
    os.environ.pop("GITHUB_TOKEN", None)
    for k in ("TMPDIR", "TEMP", "TMP"):
        os.environ.pop(k, None)
    _drop_privs()

    os.environ.setdefault("CHATGPT_SESSION_OPS_ACCOUNTS_DIR", "/var/lib/chatgpt-session-ops/accounts")
    os.environ.setdefault("CHATGPT_SESSION_OPS_RUNTIME_DIR", "/var/lib/so-mcp/chatgpt-session-ops")
    sys.path.insert(0, SO_MCP_ROOT)
    from src.session_ops.chatgpt_direct_client import ChatGPTDirectClient

    env = dict(os.environ)
    create_timeout = int(env.get("AIMBA_OWNER_CREATE_TIMEOUT_SECONDS", "1800"))
    send_timeout = int(env.get("AIMBA_OWNER_SEND_TIMEOUT_SECONDS", "1800"))
    reuse_session_id = (env.get("AIMBA_OWNER_SESSION_ID") or "").strip() or None
    allow_new_session_on_retry = (env.get("AIMBA_DISPATCH_ALLOW_NEW_SESSION_ON_RETRY") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    client = ChatGPTDirectClient.from_env(str(DB_PATH), execution_mode="gateway")
    try:
        cid, acct, reply_text = _dispatch_with_retry(
            client,
            prompt,
            env=env,
            create_timeout=create_timeout,
            send_timeout=send_timeout,
            reuse_session_id=reuse_session_id,
            allow_new_session_on_retry=allow_new_session_on_retry,
        )
    except _SoMcpRateLimitError as exc:
        print(f"chatgpt_eval_dispatch: Fail-Closed so_mcp_rate_limited ({exc.error_code}): {exc}", file=sys.stderr)
        return 8
    if not reply_text:
        print(f"chatgpt_eval_dispatch: empty assistant reply for {cid}", file=sys.stderr)
        return 3

    print(f"chatgpt_eval_dispatch: verified_conversation_id={cid} account={acct}", file=sys.stderr)
    sys.stdout.write(reply_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
