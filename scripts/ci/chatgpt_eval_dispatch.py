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
import math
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

from release_train_common import make_outcome_unknown_retry_resolver
from release_train_gemini_receipts import (
    detect_transient_gemini_bridge_reply,
    dispatch_gemini_bridge_with_receipt,
)
try:
    from release_train_prompt_budget import MAX_PROMPT_UTF8_BYTES, PROMPT_HARD_BYTE_LIMIT
except ImportError:
    from scripts.ci.release_train_prompt_budget import MAX_PROMPT_UTF8_BYTES, PROMPT_HARD_BYTE_LIMIT  # type: ignore[no-redef]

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
DEFAULT_RETRYABLE_ERROR_RETRIES = 3
MAX_RETRYABLE_ERROR_RETRIES = 5
DEFAULT_RETRYABLE_BACKOFF_SCHEDULE = (65.0, 80.0, 95.0)
MAX_RETRYABLE_DELAY_SECONDS = 300.0
NON_TERMINAL_JOB_STATUSES = frozenset({"queued", "running", "pending"})
_NON_RETRYABLE_ERROR_CODES = frozenset({
    "UNAUTHENTICATED",
    "AUTH_REQUIRED",
    "PERMISSION_DENIED",
    "INVALID_ARGUMENT",
    "NOT_FOUND",
    "FAILED_PRECONDITION",
    "ALREADY_EXISTS",
    "UNIMPLEMENTED",
})


class _OutcomeUnknownError(RuntimeError):
    """Raised when a so-mcp job fails with error code OUTCOME_UNKNOWN."""


class _RetryableJobError(RuntimeError):
    """Raised when a so-mcp job fails with an explicitly retryable transient error."""

    def __init__(self, message: str, *, code: str = "", retry_after: float | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


def _extract_retry_after_seconds(err: dict) -> float | None:
    containers = [err]
    details = err.get("details")
    if isinstance(details, dict):
        containers.append(details)
    for container in containers:
        for key in ("retry_after", "retry_after_seconds", "cooldown_seconds", "backoff_seconds"):
            raw = container.get(key)
            if raw is None or isinstance(raw, bool):
                continue
            try:
                val = float(raw)
            except (TypeError, ValueError, OverflowError):
                continue
            if math.isfinite(val) and val >= 0.0:
                return min(val, MAX_RETRYABLE_DELAY_SECONDS)
    return None


def _classify_retryable_job_error(err: object) -> tuple[bool, str, float | None]:
    if not isinstance(err, dict):
        return False, "", None
    code = str(err.get("code") or "").strip().upper()
    if code == "OUTCOME_UNKNOWN" or code in _NON_RETRYABLE_ERROR_CODES:
        return False, code, None
    if err.get("retryable") is not True:
        return False, code, None
    return True, code, _extract_retry_after_seconds(err)


def _compute_retryable_delay(
    attempt_index: int,
    retry_after: float | None,
    backoff_seconds: float | None = None,
) -> float:
    if retry_after is not None:
        return min(max(0.0, float(retry_after)), MAX_RETRYABLE_DELAY_SECONDS)
    if backoff_seconds is not None:
        return min(max(0.0, float(backoff_seconds)) * (attempt_index + 1), MAX_RETRYABLE_DELAY_SECONDS)
    idx = min(max(0, attempt_index), len(DEFAULT_RETRYABLE_BACKOFF_SCHEDULE) - 1)
    return DEFAULT_RETRYABLE_BACKOFF_SCHEDULE[idx]


_resolve_retryable_error_retries = make_outcome_unknown_retry_resolver(
    env_var="AIMBA_DISPATCH_RETRYABLE_ERROR_RETRIES",
    default=DEFAULT_RETRYABLE_ERROR_RETRIES,
    max_retries=MAX_RETRYABLE_ERROR_RETRIES,
    allow_blank_default=True,
    accepts_env=True,
)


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


_resolve_outcome_unknown_retries = make_outcome_unknown_retry_resolver(
    env_var="AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES",
    default=DEFAULT_OUTCOME_UNKNOWN_RETRIES,
    max_retries=MAX_OUTCOME_UNKNOWN_RETRIES,
    allow_blank_default=True,
    accepts_env=True,
)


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
            err_code = str(err.get("code") or "").strip().upper() if isinstance(err, dict) else ""
            detail = json.dumps(err or job, ensure_ascii=False)[:600]
            if err_code == "OUTCOME_UNKNOWN":
                raise _OutcomeUnknownError(f"so-mcp job {job_id} failed: {detail}")
            is_retryable, norm_code, retry_after = _classify_retryable_job_error(err)
            if is_retryable:
                raise _RetryableJobError(
                    f"so-mcp job {job_id} failed: {detail}",
                    code=norm_code,
                    retry_after=retry_after,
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


_DUAL_PROVIDER_ALIASES = frozenset({"hybrid", "dual", "gemini_and_chatgpt"})


def _resolve_eval_provider(env: dict[str, str]) -> str:
    raw = (env.get("AIMBA_EVAL_PROVIDER") or "chatgpt").strip().lower()
    if raw in ("gemini", "chatgpt", "gemini_with_chatgpt_fallback", "chatgpt_with_gemini_fallback"):
        return raw
    if raw in _DUAL_PROVIDER_ALIASES:
        return "gemini_with_chatgpt_fallback"
    return "chatgpt"


def _parse_cli_provider_override(argv: list[str] | None = None) -> str | None:
    args = list(sys.argv[1:] if argv is None else argv)
    for idx, tok in enumerate(args):
        if tok == "--provider" and idx + 1 < len(args):
            val = args[idx + 1].strip().lower()
            return val or None
        if tok.startswith("--provider="):
            val = tok.split("=", 1)[1].strip().lower()
            return val or None
    return None


def _dispatch_gemini_single_turn(
    client,
    prompt: str,
    *,
    send_timeout: int,
    env: dict[str, str] | None = None,
    sleep_fn=time.sleep,
) -> tuple[str, str, str]:
    eff_env = dict(os.environ) if env is None else env
    if (eff_env.get("AIMBA_GEMINI_TRANSPORT") or "direct").strip().lower() != "so_mcp":
        db_path = Path(getattr(client, "database_path", DB_PATH) or DB_PATH)
        return dispatch_gemini_bridge_with_receipt(prompt, session_db=db_path, env=eff_env)
    sub = client.enqueue(
        principal_id=PRINCIPAL_ID,
        tenant_id=TENANT_ID,
        operation="session.create",
        arguments={"account": DEFAULT_ACCOUNT, "provider": "gemini", "prompt": prompt, "work_item_id": None},
        idempotency_key=str(uuid.uuid4()),
    )
    job = _poll_job(client, sub["job_id"], timeout_seconds=send_timeout, sleep_fn=sleep_fn)
    res = job.get("result") or {}
    cid = str(res.get("conversation_id") or job.get("conversation_id") or "").strip()
    if not cid:
        raise RuntimeError(f"gemini session.create succeeded without conversation_id: {job}")
    archive_path = str(res.get("archive_path") or "").strip()
    if archive_path and Path(archive_path).is_file():
        reply_text = Path(archive_path).read_text(encoding="utf-8", errors="replace")
    else:
        reply_text = _read_full_last_assistant_message(client, cid)
    bad_reason = detect_transient_gemini_bridge_reply(
        reply_text, prompt=prompt, expected_session_id=cid,
    )
    if bad_reason is not None:
        raise RuntimeError(f"gemini so_mcp reply rejected: {bad_reason}")
    return cid, "gemini", reply_text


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
    max_retryable_retries: int | None = None,
    retryable_backoff_seconds: float | None = None,
    sleep_fn=time.sleep,
) -> tuple[str, str, str]:
    prompt_bytes = len(prompt.encode("utf-8"))
    if prompt_bytes > MAX_PROMPT_UTF8_BYTES:
        raise ValueError(
            f"chatgpt_eval_dispatch: Fail-Closed prompt exceeds {PROMPT_HARD_BYTE_LIMIT} UTF-8 byte "
            f"hard limit ({prompt_bytes} >= {PROMPT_HARD_BYTE_LIMIT})"
        )
    fixed_cid = (reuse_session_id or "").strip()
    provider_mode = _resolve_eval_provider(env)
    if not fixed_cid and provider_mode in ("gemini", "gemini_with_chatgpt_fallback"):
        try:
            return _dispatch_gemini_single_turn(
                client, prompt, send_timeout=send_timeout, env=env, sleep_fn=sleep_fn,
            )
        except Exception as exc:
            if provider_mode == "gemini":
                raise
            print(
                f"chatgpt_eval_dispatch: Gemini provider unavailable ({type(exc).__name__}: {exc}); "
                "falling back to ChatGPT",
                file=sys.stderr,
            )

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
    retryable_retries = (
        _resolve_retryable_error_retries(env)
        if max_retryable_retries is None
        else max(0, min(int(max_retryable_retries), MAX_RETRYABLE_ERROR_RETRIES))
    )
    can_retry_new_session = (not fixed_cid) or allow_new_session_on_retry
    effective_retries = retries if can_retry_new_session else 0

    def _run_with_retryable_backoff(op_label: str, fn):
        for retry_idx in range(retryable_retries + 1):
            try:
                return fn()
            except _RetryableJobError as exc:
                if retry_idx < retryable_retries:
                    delay = _compute_retryable_delay(
                        retry_idx, exc.retry_after, retryable_backoff_seconds
                    )
                    print(
                        f"chatgpt_eval_dispatch: retryable {exc.code or 'TRANSIENT'} on {op_label} "
                        f"(attempt {retry_idx + 1}/{retryable_retries + 1}); "
                        f"sleeping {delay:.1f}s before retry",
                        file=sys.stderr,
                    )
                    if delay > 0:
                        sleep_fn(delay)
                    continue
                raise RuntimeError(
                    f"so-mcp {op_label} failed after {retry_idx + 1} attempt(s) "
                    f"due to retryable {exc.code or 'TRANSIENT'}: {exc}"
                ) from exc
        raise RuntimeError(f"so-mcp {op_label} exhausted retryable retries unexpectedly")

    def _run_chatgpt_dispatch() -> tuple[str, str, str]:
        for attempt in range(effective_retries + 1):
            selected_account = _resolve_account(env) if attempt == 0 else DEFAULT_ACCOUNT
            acct = selected_account
            try:
                if attempt == 0 and fixed_cid:
                    cid = fixed_cid
                else:
                    def _create_once():
                        c_sub = client.enqueue(
                            principal_id=PRINCIPAL_ID,
                            tenant_id=TENANT_ID,
                            operation="session.create",
                            arguments={"account": selected_account, "prompt": "ping", "work_item_id": None},
                            idempotency_key=str(uuid.uuid4()),
                        )
                        return _poll_job(client, c_sub["job_id"], timeout_seconds=create_timeout, sleep_fn=sleep_fn)

                    c_job = _run_with_retryable_backoff("session.create", _create_once)
                    c_res = c_job.get("result") or {}
                    cid = str(c_res.get("conversation_id") or c_job.get("conversation_id") or "").strip()
                    resolved_acct = str(c_res.get("account") or c_job.get("resolved_account") or "").strip()
                    acct = resolved_acct if (resolved_acct and resolved_acct.lower() != "unknown") else selected_account
                    if not cid:
                        raise RuntimeError(f"session.create succeeded without conversation_id: {c_job}")

                send_account = acct if (acct and acct.lower() != "unknown") else selected_account

                def _send_once():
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
                    return _poll_job(client, s_sub["job_id"], timeout_seconds=send_timeout, sleep_fn=sleep_fn)

                _run_with_retryable_backoff("session.send", _send_once)
                reply_text = _read_full_last_assistant_message(client, cid)
                return cid, acct, reply_text
            except _OutcomeUnknownError as exc:
                if attempt < effective_retries:
                    print(
                        f"chatgpt_eval_dispatch: OUTCOME_UNKNOWN on attempt {attempt + 1}/{effective_retries + 1} "
                        f"(account={acct}); retrying with fresh session",
                        file=sys.stderr,
                    )
                    if backoff > 0:
                        sleep_fn(backoff * (attempt + 1))
                    continue
                raise RuntimeError(
                    f"so-mcp dispatch failed after {attempt + 1} attempt(s) due to OUTCOME_UNKNOWN: {exc}"
                ) from exc
        raise RuntimeError("so-mcp dispatch exhausted retries unexpectedly")

    if not fixed_cid and provider_mode == "chatgpt_with_gemini_fallback":
        try:
            return _run_chatgpt_dispatch()
        except Exception as exc:
            print(
                f"chatgpt_eval_dispatch: ChatGPT provider unavailable ({type(exc).__name__}: {exc}); "
                "falling back to Gemini",
                file=sys.stderr,
            )
            return _dispatch_gemini_single_turn(
                client, prompt, send_timeout=send_timeout, env=env, sleep_fn=sleep_fn,
            )
    return _run_chatgpt_dispatch()


def main() -> int:
    prompt = sys.stdin.read()
    if not prompt.strip():
        print("chatgpt_eval_dispatch: empty prompt on stdin", file=sys.stderr)
        return 2
    prompt_bytes = len(prompt.encode("utf-8"))
    if prompt_bytes > MAX_PROMPT_UTF8_BYTES:
        print(
            f"chatgpt_eval_dispatch: Fail-Closed prompt exceeds {PROMPT_HARD_BYTE_LIMIT} UTF-8 byte "
            f"hard limit ({prompt_bytes} >= {PROMPT_HARD_BYTE_LIMIT})",
            file=sys.stderr,
        )
        return 8

    rc = _verify_baseline_digest(dict(os.environ))
    if rc != 0:
        return rc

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
    cli_provider = _parse_cli_provider_override()
    if cli_provider:
        env["AIMBA_EVAL_PROVIDER"] = cli_provider
    create_timeout = int(env.get("AIMBA_OWNER_CREATE_TIMEOUT_SECONDS", "1800"))
    send_timeout = int(env.get("AIMBA_OWNER_SEND_TIMEOUT_SECONDS", "1800"))
    reuse_session_id = (env.get("AIMBA_OWNER_SESSION_ID") or "").strip() or None
    allow_new_session_on_retry = (env.get("AIMBA_DISPATCH_ALLOW_NEW_SESSION_ON_RETRY") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    client = ChatGPTDirectClient.from_env(str(DB_PATH), execution_mode="gateway")
    cid, acct, reply_text = _dispatch_with_retry(
        client,
        prompt,
        env=env,
        create_timeout=create_timeout,
        send_timeout=send_timeout,
        reuse_session_id=reuse_session_id,
        allow_new_session_on_retry=allow_new_session_on_retry,
    )
    if not reply_text:
        print(f"chatgpt_eval_dispatch: empty assistant reply for {cid}", file=sys.stderr)
        return 3

    print(f"chatgpt_eval_dispatch: verified_conversation_id={cid} account={acct}", file=sys.stderr)
    sys.stdout.write(reply_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
