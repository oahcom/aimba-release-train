#!/usr/bin/env python3
"""Embedded loopback OIDC HTTP trigger for AIMBA Release Train Owner Gate (Issue #441).

Runs inside `aimba-release-train-turbo.py` so polling (Pull) and immediate CI OIDC
triggers (Push) share one process, one runtime config (`eval_cmd`, `repo_root`,
`session_db`), one Ed25519 signing key, and one in-process `(repo, pr, head_sha)`
deduplication lock.
"""
from __future__ import annotations

import json
import math
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

try:
    import jwt
    from jwt.algorithms import RSAAlgorithm
except ImportError:  # pragma: no cover - surfaced clearly at startup if enabled
    jwt = None  # type: ignore[assignment]
    RSAAlgorithm = None  # type: ignore[assignment]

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
    is_owner_gate_inflight,
)
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.release_train_locking import resolve_optional_repo_profile, resolve_repo_trusted_logins

ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks"
ALLOWED_JOSE_HEADERS = frozenset({"alg", "kid", "typ", "x5t"})
MAX_BODY_BYTES = 16384
MAX_TOKEN_BYTES = 16384
_CONTENT_LEN_RE = re.compile(r"^[0-9]{1,10}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def is_http_trigger_enabled(env: Mapping[str, str] | None = None) -> bool:
    eff = os.environ if env is None else env
    return (eff.get("AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED") or "").strip().lower() in _TRUTHY


class OIDCError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _open_pinned_url(url: str, timeout: float) -> Any:
    opener = urllib.request.build_opener(_NoRedirect())
    return opener.open(url, timeout=timeout)


@dataclass(frozen=True)
class OwnerGateHttpTriggerConfig:
    host: str = "127.0.0.1"
    port: int = 8794
    audience: str = "https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger"
    allowed_repository: str = "oahcom/AiMemoryBrainArchitecture"
    allowed_owner: str = "oahcom"
    allowed_workflow_path: str = ".github/workflows/owner-gate-oidc-trigger.yml"
    jwks_url: str = DEFAULT_JWKS_URL
    jwks_timeout_seconds: float = 5.0
    jwks_ttl_seconds: float = 3600.0
    max_workers: int = 4
    max_queue_size: int = 64

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "OwnerGateHttpTriggerConfig":
        eff = os.environ if env is None else env
        host = (eff.get("AIMBA_OWNER_GATE_HTTP_HOST") or "127.0.0.1").strip()
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(f"AIMBA_OWNER_GATE_HTTP_HOST must be loopback, got {host!r}")
        port = int((eff.get("AIMBA_OWNER_GATE_HTTP_PORT") or "8794").strip())
        if not (0 <= port <= 65535):
            raise ValueError(f"Invalid AIMBA_OWNER_GATE_HTTP_PORT: {port}")
        repo = (eff.get("AIMBA_OWNER_GATE_OIDC_ALLOWED_REPO") or "oahcom/AiMemoryBrainArchitecture").strip()
        owner = (eff.get("AIMBA_OWNER_GATE_OIDC_ALLOWED_OWNER") or repo.split("/", 1)[0]).strip()
        wf_path = (
            eff.get("AIMBA_OWNER_GATE_OIDC_WORKFLOW_PATH")
            or ".github/workflows/owner-gate-oidc-trigger.yml"
        ).strip().lstrip("/")
        audience = (
            eff.get("AIMBA_OWNER_GATE_OIDC_AUDIENCE")
            or "https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger"
        ).strip()
        jwks_url = (eff.get("AIMBA_OWNER_GATE_OIDC_JWKS_URL") or DEFAULT_JWKS_URL).strip()
        return cls(
            host=host,
            port=port,
            audience=audience,
            allowed_repository=repo,
            allowed_owner=owner,
            allowed_workflow_path=wf_path,
            jwks_url=jwks_url,
            max_workers=max(1, int((eff.get("AIMBA_OWNER_GATE_HTTP_MAX_WORKERS") or "4").strip())),
            max_queue_size=max(1, int((eff.get("AIMBA_OWNER_GATE_HTTP_MAX_QUEUE") or "64").strip())),
        )

    def workflow_ref_pattern(self) -> re.Pattern[str]:
        return re.compile(
            r"\A"
            + re.escape(self.allowed_repository)
            + r"/"
            + re.escape(self.allowed_workflow_path)
            + r"@refs/pull/([0-9]+)/merge\Z"
        )


class JWKSCache:
    def __init__(
        self,
        url: str,
        timeout: float = 5.0,
        ttl: float = 3600.0,
        *,
        opener: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.url, self.timeout, self.ttl = url, timeout, ttl
        self.opener = opener or _open_pinned_url
        self.clock = clock
        self.lock = threading.Lock()
        self.keys: dict[str, Any] = {}
        self.expires = 0.0
        self.last_unknown_refresh = -math.inf

    def _fetch(self) -> None:
        if RSAAlgorithm is None:
            raise OIDCError("OIDC_JWT_UNAVAILABLE")
        try:
            with self.opener(self.url, timeout=self.timeout) as response:
                if response.geturl() != self.url:
                    raise ValueError("redirect refused")
                raw = response.read(262145)
            if len(raw) > 262144:
                raise ValueError("jwks too large")
            payload = json.loads(raw)
            keys = payload.get("keys")
            if not isinstance(keys, list) or not keys or len(keys) > 100:
                raise ValueError("invalid jwks")
            parsed: dict[str, Any] = {}
            for item in keys:
                if (
                    isinstance(item, dict)
                    and item.get("kty") == "RSA"
                    and item.get("use", "sig") == "sig"
                    and item.get("alg", "RS256") == "RS256"
                    and isinstance(item.get("kid"), str)
                    and item["kid"]
                    and len(item["kid"]) <= 256
                    and not (set(item) & {"d", "p", "q", "dp", "dq", "qi", "oth"})
                ):
                    kid = item["kid"]
                    if kid in parsed:
                        raise ValueError("duplicate kid")
                    key = RSAAlgorithm.from_jwk(json.dumps(item))
                    if key.key_size < 2048:
                        raise ValueError("weak RSA key")
                    parsed[kid] = key
            if not parsed:
                raise ValueError("no signing keys")
        except OIDCError:
            raise
        except Exception as exc:
            raise OIDCError("OIDC_JWKS_UNAVAILABLE") from exc
        self.keys = parsed
        self.expires = self.clock() + self.ttl

    def get(self, kid: str) -> Any:
        with self.lock:
            now = self.clock()
            if now >= self.expires:
                self._fetch()
                if kid not in self.keys:
                    self.last_unknown_refresh = now
            elif kid not in self.keys and now - self.last_unknown_refresh >= min(30.0, self.ttl):
                self.last_unknown_refresh = now
                self._fetch()
            key = self.keys.get(kid)
            if key is None:
                raise OIDCError("OIDC_TOKEN_INVALID")
            return key


def verify_oidc_token(
    token: str,
    config: OwnerGateHttpTriggerConfig,
    jwks: JWKSCache,
) -> tuple[dict[str, Any], int]:
    """Verify GitHub Actions OIDC RS256 token and return `(claims, token_pr_number)`."""
    if jwt is None:
        raise OIDCError("OIDC_JWT_UNAVAILABLE")
    if not token or len(token) > MAX_TOKEN_BYTES:
        raise OIDCError("OIDC_TOKEN_MISSING" if not token else "OIDC_TOKEN_INVALID")
    try:
        header = jwt.get_unverified_header(token)
        x5t = header.get("x5t")
        if (
            header.get("alg") != "RS256"
            or not isinstance(header.get("kid"), str)
            or not header["kid"]
            or len(header["kid"]) > 256
            or (set(header) - ALLOWED_JOSE_HEADERS)
            or header.get("typ", "JWT") != "JWT"
            or ("x5t" in header and (not isinstance(x5t, str) or not x5t or len(x5t) > 256))
        ):
            raise OIDCError("OIDC_TOKEN_INVALID")
        key = jwks.get(header["kid"])
        claims = jwt.decode(
            token,
            key=key,
            algorithms=["RS256"],
            audience=config.audience,
            issuer=ISSUER,
            leeway=30,
            options={
                "require": [
                    "iss",
                    "aud",
                    "exp",
                    "nbf",
                    "iat",
                    "repository",
                    "repository_owner",
                    "job_workflow_ref",
                ]
            },
        )
    except OIDCError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise OIDCError("OIDC_TOKEN_EXPIRED") from exc
    except Exception as exc:
        raise OIDCError("OIDC_TOKEN_INVALID") from exc

    if not isinstance(claims.get("aud"), str) or claims.get("aud") != config.audience:
        raise OIDCError("OIDC_TOKEN_INVALID")
    if (
        claims.get("repository") != config.allowed_repository
        or claims.get("repository_owner") != config.allowed_owner
    ):
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    wf_ref = claims.get("job_workflow_ref")
    if not isinstance(wf_ref, str):
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    match = config.workflow_ref_pattern().fullmatch(wf_ref)
    if not match:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    token_pr = int(match.group(1))
    if token_pr <= 0:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    return claims, token_pr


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


def dispatch_single_pr_owner_gate(
    *,
    repo: str,
    pr_number: int,
    head_sha: str,
    repo_root: Path,
    eval_cmd: str,
    session_db: Path | str | None = None,
    attempt_state_path: Path | None = None,
    trusted_logins: Sequence[str] | None = None,
    stop_requested_fn: Callable[[], bool] | None = None,
    fetch_pr_fn: Callable[[str, int], Mapping[str, Any]] = _default_fetch_single_pr,
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
) -> dict[str, Any]:
    """Run in-process single-PR Owner Gate evaluation using turbo's shared config & mutex."""
    clean_repo = (repo or "").strip()
    clean_sha = (head_sha or "").strip().lower()
    if not _REPO_RE.fullmatch(clean_repo):
        raise ValueError(f"Invalid repo: {repo!r}")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError(f"Invalid pr_number: {pr_number!r}")
    if not _HEX40_RE.fullmatch(clean_sha):
        raise ValueError(f"Invalid 40-hex head_sha: {head_sha!r}")

    if is_owner_gate_inflight(clean_repo, pr_number, clean_sha):
        return {
            "repo": clean_repo,
            "pr_number": pr_number,
            "head_sha": clean_sha,
            "status": "in_progress",
            "deduped": True,
        }

    pr = dict(fetch_pr_fn(clean_repo, pr_number))
    pr_state = str(pr.get("state") or "").strip().upper()
    if pr_state != "OPEN":
        return {
            "repo": clean_repo,
            "pr_number": pr_number,
            "head_sha": clean_sha,
            "status": "skipped_not_open",
            "pr_state": pr_state,
            "deduped": False,
        }

    live_head = str(pr.get("headRefOid") or "").strip().lower()
    if live_head != clean_sha:
        return {
            "repo": clean_repo,
            "pr_number": pr_number,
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
            "pr_number": pr_number,
            "head_sha": clean_sha,
            "status": "ineligible_pr",
            "deduped": False,
        }

    comments = list(get_comments_fn(clean_repo, pr_number))
    eff_attempt_path = attempt_state_path if attempt_state_path is not None else default_attempt_state_path()
    action: PRGateAction = evaluate_pr_owner_gate(
        clean_repo,
        pr,
        comments=comments,
        trusted_logins=trusted,
        eval_cmd=eval_cmd,
        repo_root=repo_root,
        attempt_state_path=eff_attempt_path,
        run_owner_review_fn=run_owner_review_fn,
        post_comment_fn=post_comment_fn,
        rerun_pr_gate_fn=rerun_pr_gate_fn,
        remove_retry_label_fn=remove_retry_label_fn,
        stop_requested_fn=stop_requested_fn,
        session_db=session_db,
    )
    if action.action == "in_progress_deduped":
        return {
            "repo": clean_repo,
            "pr_number": pr_number,
            "head_sha": clean_sha,
            "status": "in_progress",
            "deduped": True,
        }
    return {
        "repo": clean_repo,
        "pr_number": pr_number,
        "head_sha": clean_sha,
        "status": "evaluated",
        "deduped": False,
        "action": asdict(action),
    }


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class OwnerGateHttpTriggerServer:
    """Embedded loopback HTTP server + bounded async worker pool for release_train_turbo."""

    def __init__(
        self,
        config: OwnerGateHttpTriggerConfig,
        *,
        dispatch_fn: Callable[[str, int, str], dict[str, Any]],
        jwks: JWKSCache | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        self.config = config
        self.dispatch_fn = dispatch_fn
        self.jwks = jwks or JWKSCache(
            config.jwks_url,
            timeout=config.jwks_timeout_seconds,
            ttl=config.jwks_ttl_seconds,
        )
        self.stop_event = stop_event or threading.Event()
        self._queue: queue.Queue[tuple[str, int, str] | None] = queue.Queue(maxsize=config.max_queue_size)
        self._queued_lock = threading.Lock()
        self._queued_keys: set[tuple[str, int, str]] = set()
        self._workers: list[threading.Thread] = []
        self._httpd: _ReusableThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None

    @property
    def server_address(self) -> tuple[str, int]:
        if self._httpd is None:
            return (self.config.host, self.config.port)
        host, port = self._httpd.server_address[:2]
        return (str(host), int(port))

    def enqueue(self, repo: str, pr_number: int, head_sha: str) -> tuple[int, dict[str, Any]]:
        key = (repo.lower(), pr_number, head_sha.lower())
        if is_owner_gate_inflight(repo, pr_number, head_sha):
            return 202, {
                "status": "in_progress",
                "deduped": True,
                "repo": repo,
                "pr_number": pr_number,
                "head_sha": head_sha.lower(),
            }
        with self._queued_lock:
            if key in self._queued_keys:
                return 202, {
                    "status": "in_progress",
                    "deduped": True,
                    "repo": repo,
                    "pr_number": pr_number,
                    "head_sha": head_sha.lower(),
                }
            try:
                self._queue.put_nowait((repo, pr_number, head_sha.lower()))
            except queue.Full:
                return 429, {"error": "TRIGGER_QUEUE_FULL"}
            self._queued_keys.add(key)
        return 202, {
            "status": "accepted",
            "deduped": False,
            "repo": repo,
            "pr_number": pr_number,
            "head_sha": head_sha.lower(),
        }

    def _worker_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                return
            repo, pr_number, head_sha = item
            key = (repo.lower(), pr_number, head_sha.lower())
            try:
                if not self.stop_event.is_set():
                    res = self.dispatch_fn(repo, pr_number, head_sha)
                    print(
                        f"[owner-gate-http] dispatched {repo}#{pr_number}@{head_sha[:12]} status={res.get('status')}",
                        file=sys.stderr,
                    )
            except Exception as exc:
                print(
                    f"[owner-gate-http] WARNING: dispatch failed for {repo}#{pr_number}: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
            finally:
                with self._queued_lock:
                    self._queued_keys.discard(key)
                self._queue.task_done()

    def _build_handler_cls(self) -> type[BaseHTTPRequestHandler]:
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            timeout = 5.0
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, payload: Mapping[str, Any]) -> None:
                body = json.dumps(payload, sort_keys=True).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
                self._send_json(code, {"error": message or "HTTP_ERROR"})

            def _method_not_allowed(self) -> None:
                self._send_json(405, {"error": "METHOD_NOT_ALLOWED"})

            def do_GET(self) -> None:
                if self.path == "/healthz":
                    self._send_json(200, {"status": "ok"})
                    return
                self._send_json(404, {"error": "NOT_FOUND"})

            def do_PUT(self) -> None:
                self._method_not_allowed()

            def do_DELETE(self) -> None:
                self._method_not_allowed()

            def do_PATCH(self) -> None:
                self._method_not_allowed()

            def do_HEAD(self) -> None:
                self._method_not_allowed()

            def do_OPTIONS(self) -> None:
                self._method_not_allowed()

            def do_TRACE(self) -> None:
                self._method_not_allowed()

            def do_CONNECT(self) -> None:
                self._method_not_allowed()

            def do_POST(self) -> None:
                if self.path != "/v1/owner-gate/trigger":
                    self._send_json(404, {"error": "NOT_FOUND"})
                    return
                if self.headers.get_all("Transfer-Encoding"):
                    self._send_json(400, {"error": "TRANSFER_ENCODING_NOT_ALLOWED"})
                    return
                cl_headers = self.headers.get_all("Content-Length") or []
                if len(cl_headers) != 1:
                    self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                    return
                raw_len = cl_headers[0].strip()
                if not _CONTENT_LEN_RE.fullmatch(raw_len):
                    self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                    return
                length = int(raw_len)
                if length <= 0 or length > MAX_BODY_BYTES:
                    self._send_json(413 if length > MAX_BODY_BYTES else 400, {"error": "PAYLOAD_TOO_LARGE" if length > MAX_BODY_BYTES else "EMPTY_BODY"})
                    return

                auth = (self.headers.get("Authorization") or "").strip()
                if not auth.startswith("Bearer "):
                    self._send_json(401, {"error": "OIDC_TOKEN_MISSING"})
                    return
                token = auth[len("Bearer "):].strip()
                try:
                    _claims, token_pr = verify_oidc_token(token, owner.config, owner.jwks)
                except OIDCError as exc:
                    status = 503 if exc.code in ("OIDC_JWKS_UNAVAILABLE", "OIDC_JWT_UNAVAILABLE") else (403 if exc.code == "OIDC_CLAIM_MISMATCH" else 401)
                    self._send_json(status, {"error": exc.code})
                    return

                try:
                    raw_body = self.rfile.read(length)
                    payload = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"error": "INVALID_JSON"})
                    return
                if not isinstance(payload, dict):
                    self._send_json(400, {"error": "INVALID_PAYLOAD"})
                    return

                repo = str(payload.get("repo") or "").strip()
                pr_number = payload.get("pr_number")
                head_sha = str(payload.get("head_sha") or "").strip().lower()
                if (
                    not _REPO_RE.fullmatch(repo)
                    or isinstance(pr_number, bool)
                    or not isinstance(pr_number, int)
                    or pr_number <= 0
                    or not _HEX40_RE.fullmatch(head_sha)
                ):
                    self._send_json(400, {"error": "INVALID_PAYLOAD"})
                    return
                # Bind payload repo & PR number strictly to verified OIDC JWT claims.
                if repo != owner.config.allowed_repository or pr_number != token_pr:
                    self._send_json(403, {"error": "OIDC_PAYLOAD_MISMATCH"})
                    return

                code, resp = owner.enqueue(repo, pr_number, head_sha)
                self._send_json(code, resp)

        return _Handler

    def start(self) -> None:
        self._httpd = _ReusableThreadingHTTPServer((self.config.host, self.config.port), self._build_handler_cls())
        for idx in range(self.config.max_workers):
            t = threading.Thread(target=self._worker_loop, name=f"owner-gate-http-worker-{idx}", daemon=True)
            t.start()
            self._workers.append(t)
        self._server_thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="owner-gate-http-server",
            daemon=True,
        )
        self._server_thread.start()
        host, port = self.server_address
        print(f"[owner-gate-http] listening on http://{host}:{port}/v1/owner-gate/trigger", file=sys.stderr)

    def stop(self, timeout_seconds: float = 5.0) -> None:
        self.stop_event.set()
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
            except Exception:
                pass
            try:
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        if self._server_thread is not None:
            self._server_thread.join(timeout=timeout_seconds)
            self._server_thread = None
        for _ in self._workers:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
        for t in self._workers:
            t.join(timeout=timeout_seconds)
        self._workers.clear()
