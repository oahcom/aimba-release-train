#!/usr/bin/env python3
"""Embedded loopback OIDC HTTP trigger for AIMBA Release Train Owner Gate (Issue #441)."""
from __future__ import annotations

import json, math, os, queue, re, subprocess, sys, threading, time, urllib.request
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

try:
    import jwt
    from jwt.algorithms import RSAAlgorithm
except ImportError:  # pragma: no cover
    jwt = None  # type: ignore[assignment]
    RSAAlgorithm = None  # type: ignore[assignment]

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci.owner_gate_state import OwnerReviewOutcome, PRGateAction, default_attempt_state_path, is_eligible_release_pr
from scripts.ci.pr_owner_gate import (
    _default_get_pr_comments, _default_post_pr_comment, _default_remove_retry_label,
    _default_rerun_failed_pr_gate, _default_run_owner_review, cleanup_stale_inflight_locks,
    evaluate_pr_owner_gate, is_owner_gate_inflight,
)
from scripts.ci._release_train_turbo_lifecycle import current_cst_date as _default_current_cst_date
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.release_train_locking import resolve_optional_repo_profile, resolve_repo_trusted_logins

ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks"
ALLOWED_JOSE_HEADERS = frozenset({"alg", "kid", "typ", "x5t"})
MAX_BODY_BYTES = MAX_TOKEN_BYTES = 16384
_CONTENT_LEN_RE = re.compile(r"^[0-9]{1,10}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _validate_pinned_jwks_url(raw: str | None) -> str:
    val = (raw or DEFAULT_JWKS_URL).strip()
    if val != DEFAULT_JWKS_URL:
        raise ValueError(f"AIMBA_OWNER_GATE_OIDC_JWKS_URL must be pinned to {DEFAULT_JWKS_URL}, got {val!r}")
    return val


def is_http_trigger_enabled(env: Mapping[str, str] | None = None) -> bool:
    return ((os.environ if env is None else env).get("AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED") or "").strip().lower() in _TRUTHY


class OIDCError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _open_pinned_url(url: str, timeout: float) -> Any:
    return urllib.request.build_opener(_NoRedirect()).open(url, timeout=timeout)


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
    attempt_state_path: Path | None = None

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
        wf = (eff.get("AIMBA_OWNER_GATE_OIDC_WORKFLOW_PATH") or ".github/workflows/owner-gate-oidc-trigger.yml").strip().lstrip("/")
        aud = (eff.get("AIMBA_OWNER_GATE_OIDC_AUDIENCE") or "https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger").strip()
        return cls(
            host=host, port=port, audience=aud, allowed_repository=repo, allowed_owner=owner,
            allowed_workflow_path=wf, jwks_url=_validate_pinned_jwks_url(eff.get("AIMBA_OWNER_GATE_OIDC_JWKS_URL")),
            max_workers=max(1, int((eff.get("AIMBA_OWNER_GATE_HTTP_MAX_WORKERS") or "4").strip())),
            max_queue_size=max(1, int((eff.get("AIMBA_OWNER_GATE_HTTP_MAX_QUEUE") or "64").strip())),
            attempt_state_path=(
                Path(raw_state)
                if (raw_state := (eff.get("AIMBA_OWNER_GATE_ATTEMPT_STATE_PATH") or "").strip())
                else None
            ),
        )

    def workflow_ref_pattern(self) -> re.Pattern[str]:
        return re.compile(r"\A" + re.escape(self.allowed_repository) + r"/" + re.escape(self.allowed_workflow_path) + r"@refs/pull/([0-9]+)/merge\Z")


class JWKSCache:
    def __init__(self, url: str, timeout: float = 5.0, ttl: float = 3600.0, *, opener: Callable[..., Any] | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.url, self.timeout, self.ttl = url, timeout, ttl
        self.opener, self.clock = opener or _open_pinned_url, clock
        self.lock, self.keys, self.expires, self.last_unknown_refresh = threading.Lock(), {}, 0.0, -math.inf

    def _fetch(self) -> None:
        if RSAAlgorithm is None:
            raise OIDCError("OIDC_JWT_UNAVAILABLE")
        try:
            with self.opener(self.url, timeout=self.timeout) as resp:
                if resp.geturl() != self.url:
                    raise ValueError("redirect refused")
                raw = resp.read(262145)
            if len(raw) > 262144:
                raise ValueError("jwks too large")
            keys = json.loads(raw).get("keys")
            if not isinstance(keys, list) or not keys or len(keys) > 100:
                raise ValueError("invalid jwks")
            parsed: dict[str, Any] = {}
            for item in keys:
                if (isinstance(item, dict) and item.get("kty") == "RSA" and item.get("use", "sig") == "sig"
                        and item.get("alg", "RS256") == "RS256" and isinstance(item.get("kid"), str)
                        and 0 < len(item["kid"]) <= 256 and not (set(item) & {"d", "p", "q", "dp", "dq", "qi", "oth"})):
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
        self.keys, self.expires = parsed, self.clock() + self.ttl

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


def verify_oidc_token(token: str, config: OwnerGateHttpTriggerConfig, jwks: JWKSCache) -> tuple[dict[str, Any], int]:
    if jwt is None:
        raise OIDCError("OIDC_JWT_UNAVAILABLE")
    if not token or len(token) > MAX_TOKEN_BYTES:
        raise OIDCError("OIDC_TOKEN_MISSING" if not token else "OIDC_TOKEN_INVALID")
    try:
        hdr = jwt.get_unverified_header(token)
        x5t = hdr.get("x5t")
        if (hdr.get("alg") != "RS256" or not isinstance(hdr.get("kid"), str) or not (0 < len(hdr["kid"]) <= 256)
                or (set(hdr) - ALLOWED_JOSE_HEADERS) or hdr.get("typ", "JWT") != "JWT"
                or ("x5t" in hdr and (not isinstance(x5t, str) or not (0 < len(x5t) <= 256)))):
            raise OIDCError("OIDC_TOKEN_INVALID")
        claims = jwt.decode(
            token, key=jwks.get(hdr["kid"]), algorithms=["RS256"], audience=config.audience, issuer=ISSUER, leeway=30,
            options={"require": ["iss", "aud", "exp", "nbf", "iat", "repository", "repository_owner", "job_workflow_ref"]},
        )
    except OIDCError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise OIDCError("OIDC_TOKEN_EXPIRED") from exc
    except Exception as exc:
        raise OIDCError("OIDC_TOKEN_INVALID") from exc
    if not isinstance(claims.get("aud"), str) or claims.get("aud") != config.audience:
        raise OIDCError("OIDC_TOKEN_INVALID")
    wf_ref = claims.get("job_workflow_ref")
    match = config.workflow_ref_pattern().fullmatch(wf_ref) if isinstance(wf_ref, str) else None
    if claims.get("repository") != config.allowed_repository or claims.get("repository_owner") != config.allowed_owner or not match:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    token_pr = int(match.group(1))
    if token_pr <= 0:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    return claims, token_pr


def _default_fetch_single_pr(repo: str, pr_number: int) -> dict[str, Any]:
    fields = "number,title,url,state,isDraft,baseRefName,baseRefOid,headRefName,headRefOid,isCrossRepository,author,labels,mergeable,mergeStateStatus"
    proc = subprocess.run(["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", fields], capture_output=True, text=True, timeout=30, check=False, env=build_github_git_env())
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr view failed for {repo}#{pr_number}: {(proc.stderr or proc.stdout or proc.returncode)!s}"[:300])
    data = json.loads(proc.stdout)
    if not isinstance(data, dict):
        raise RuntimeError(f"Unexpected gh pr view JSON for {repo}#{pr_number}")
    return data


def _is_future_release_branch(base_ref: str, *, today_cst: str) -> bool:
    if not base_ref.startswith("release/"):
        return False
    branch_date = base_ref[len("release/"):]
    return len(branch_date) == 10 and branch_date > today_cst


def dispatch_single_pr_owner_gate(
    *, repo: str, pr_number: int, head_sha: str, repo_root: Path, eval_cmd: str,
    session_db: Path | str | None = None, attempt_state_path: Path | None = None, trusted_logins: Sequence[str] | None = None,
    active_release_branch: str | None = None,
    stop_requested_fn: Callable[[], bool] | None = None,
    shutdown_deadline_fn: Callable[[], float | None] | None = None,
    abort_grace_seconds: float | None = None,
    current_cst_date_fn: Callable[[], str] = _default_current_cst_date,
    fetch_pr_fn: Callable[[str, int], Mapping[str, Any]] = _default_fetch_single_pr,
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
) -> dict[str, Any]:
    clean_repo, clean_sha, eff_state_path = (repo or "").strip(), (head_sha or "").strip().lower(), (attempt_state_path if attempt_state_path is not None else default_attempt_state_path())
    if not _REPO_RE.fullmatch(clean_repo) or isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0 or not _HEX40_RE.fullmatch(clean_sha):
        raise ValueError(f"Invalid trigger inputs: repo={repo!r} pr={pr_number!r} sha={head_sha!r}")
    if is_owner_gate_inflight(clean_repo, pr_number, clean_sha, attempt_state_path=eff_state_path):
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "in_progress", "deduped": True}
    pr = dict(fetch_pr_fn(clean_repo, pr_number))
    pr_state = str(pr.get("state") or "").strip().upper()
    if pr_state != "OPEN":
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "skipped_not_open", "pr_state": pr_state, "deduped": False}
    live_head = str(pr.get("headRefOid") or "").strip().lower()
    if live_head != clean_sha:
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "live_head_sha": live_head, "status": "stale_head", "deduped": False}
    trusted = resolve_repo_trusted_logins(clean_repo, trusted_logins, profile=resolve_optional_repo_profile(clean_repo))
    if not is_eligible_release_pr(pr, active_release_branch=active_release_branch, trusted_logins=trusted):
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "ineligible_pr", "deduped": False}
    base_ref = str(pr.get("baseRefName") or "").strip()
    if active_release_branch is None and _is_future_release_branch(base_ref, today_cst=current_cst_date_fn()):
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "ineligible_pr", "deduped": False}
    action: PRGateAction = evaluate_pr_owner_gate(
        clean_repo, pr, comments=list(get_comments_fn(clean_repo, pr_number)), trusted_logins=trusted, eval_cmd=eval_cmd,
        repo_root=repo_root, attempt_state_path=eff_state_path,
        run_owner_review_fn=run_owner_review_fn, post_comment_fn=post_comment_fn, rerun_pr_gate_fn=rerun_pr_gate_fn,
        remove_retry_label_fn=remove_retry_label_fn, stop_requested_fn=stop_requested_fn, session_db=session_db,
        shutdown_deadline_fn=shutdown_deadline_fn, abort_grace_seconds=abort_grace_seconds,
    )
    if action.action == "in_progress_deduped":
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "in_progress", "deduped": True}
    return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "evaluated", "deduped": False, "action": asdict(action)}


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    trigger_owner: "OwnerGateHttpTriggerServer"


class _OwnerGateTriggerHandler(BaseHTTPRequestHandler):
    timeout = 5.0
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(
        self,
        code: int,
        payload: Mapping[str, Any],
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        # Ensure malformed request lines (where BaseHTTPRequestHandler leaves request_version="HTTP/0.9")
        # still emit a valid HTTP/1.1 status line and response headers.
        if getattr(self, "request_version", None) == "HTTP/0.9":
            self.request_version = self.protocol_version
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
        self.end_headers()
        if getattr(self, "command", None) != "HEAD" and code not in (204, 304):
            self.wfile.write(body)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._send_json(code, {"error": message or "HTTP_ERROR"})

    def _mna(self) -> None:
        allow = "GET" if self.path == "/healthz" else ("POST" if self.path == "/v1/owner-gate/trigger" else "GET, POST")
        self._send_json(405, {"error": "METHOD_NOT_ALLOWED"}, extra_headers={"Allow": allow})

    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = do_CONNECT = _mna

    def do_GET(self) -> None:
        if self.path != "/healthz":
            self._send_json(404, {"error": "NOT_FOUND"})
            return
        self._send_json(200, self.server.trigger_owner.health_snapshot())  # type: ignore[attr-defined]

    def _validate_framing(self) -> tuple[int | None, tuple[int, str] | None]:
        if self.headers.get_all("Transfer-Encoding"):
            return None, (400, "TRANSFER_ENCODING_NOT_ALLOWED")
        cl = self.headers.get_all("Content-Length") or []
        if len(cl) != 1 or not _CONTENT_LEN_RE.fullmatch(cl[0].strip()):
            return None, (400, "INVALID_CONTENT_LENGTH")
        length = int(cl[0].strip())
        if length <= 0 or length > MAX_BODY_BYTES:
            return None, (413 if length > MAX_BODY_BYTES else 400, "PAYLOAD_TOO_LARGE" if length > MAX_BODY_BYTES else "EMPTY_BODY")
        return length, None

    def _read_trigger_payload(self, length: int) -> tuple[tuple[str, int, str] | None, tuple[int, str] | None]:
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return None, (400, "INVALID_JSON")
        if not isinstance(payload, dict):
            return None, (400, "INVALID_PAYLOAD")
        repo, pr_num, sha = str(payload.get("repo") or "").strip(), payload.get("pr_number"), str(payload.get("head_sha") or "").strip().lower()
        if not _REPO_RE.fullmatch(repo) or isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num <= 0 or not _HEX40_RE.fullmatch(sha):
            return None, (400, "INVALID_PAYLOAD")
        return (repo, pr_num, sha), None

    def do_POST(self) -> None:
        if self.path != "/v1/owner-gate/trigger":
            return self._send_json(404, {"error": "NOT_FOUND"})
        length, err = self._validate_framing()
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        assert length is not None
        owner = self.server.trigger_owner  # type: ignore[attr-defined]
        auth = (self.headers.get("Authorization") or "").strip()
        if not auth.startswith("Bearer "):
            return self._send_json(401, {"error": "OIDC_TOKEN_MISSING"})
        try:
            _claims, token_pr = verify_oidc_token(auth[7:].strip(), owner.config, owner.jwks)
        except OIDCError as exc:
            status = 503 if exc.code in ("OIDC_JWKS_UNAVAILABLE", "OIDC_JWT_UNAVAILABLE") else (403 if exc.code == "OIDC_CLAIM_MISMATCH" else 401)
            return self._send_json(status, {"error": exc.code})
        parsed, err = self._read_trigger_payload(length)
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        assert parsed is not None
        repo, pr_num, sha = parsed
        if repo != owner.config.allowed_repository or pr_num != token_pr:
            return self._send_json(403, {"error": "OIDC_PAYLOAD_MISMATCH"})
        code, resp = owner.enqueue(repo, pr_num, sha)
        self._send_json(code, resp)


class OwnerGateHttpTriggerServer:
    def __init__(
        self,
        config: OwnerGateHttpTriggerConfig,
        *,
        dispatch_fn: Callable[[str, int, str], dict[str, Any]],
        jwks: JWKSCache | None = None,
        stop_event: threading.Event | None = None,
        attempt_state_path: Path | None = None,
    ) -> None:
        self.config, self.dispatch_fn = config, dispatch_fn
        self.attempt_state_path = (
            attempt_state_path
            if attempt_state_path is not None
            else (config.attempt_state_path if config.attempt_state_path is not None else default_attempt_state_path())
        )
        self.jwks = jwks or JWKSCache(config.jwks_url, timeout=config.jwks_timeout_seconds, ttl=config.jwks_ttl_seconds)
        self.stop_event = stop_event or threading.Event()
        self._queue: queue.Queue[tuple[str, int, str] | None] = queue.Queue(maxsize=config.max_queue_size)
        self._queued_lock, self._queued_keys = threading.Lock(), set()
        self._dispatch_failures: int = 0
        self._consecutive_dispatch_failures: int = 0
        self._last_dispatch_error: dict[str, Any] | None = None
        self._workers: list[threading.Thread] = []
        self._httpd: _ReusableThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None

    @property
    def server_address(self) -> tuple[str, int]:
        if self._httpd is None:
            return (self.config.host, self.config.port)
        return (str(self._httpd.server_address[0]), int(self._httpd.server_address[1]))

    def enqueue(self, repo: str, pr_number: int, head_sha: str) -> tuple[int, dict[str, Any]]:
        sha, key = head_sha.lower(), (repo.lower(), pr_number, head_sha.lower())
        with self._queued_lock:
            if is_owner_gate_inflight(repo, pr_number, sha, attempt_state_path=self.attempt_state_path) or key in self._queued_keys:
                return 202, {"status": "in_progress", "deduped": True, "repo": repo, "pr_number": pr_number, "head_sha": sha}
            try:
                self._queue.put_nowait((repo, pr_number, sha))
            except queue.Full:
                return 429, {"error": "TRIGGER_QUEUE_FULL"}
            self._queued_keys.add(key)
        return 202, {"status": "accepted", "deduped": False, "repo": repo, "pr_number": pr_number, "head_sha": sha}

    def _record_dispatch_failure(self, repo: str, pr_number: int, head_sha: str, error_type: str, message: str) -> None:
        from scripts.ci.release_train_status import _safe_error

        safe_msg = _safe_error(str(message))[:300]
        with self._queued_lock:
            self._dispatch_failures += 1
            self._consecutive_dispatch_failures += 1
            self._last_dispatch_error = {
                "repo": repo,
                "pr_number": pr_number,
                "head_sha": head_sha[:12],
                "error_type": str(error_type),
                "message": safe_msg,
            }

    def health_snapshot(self) -> dict[str, Any]:
        with self._queued_lock:
            if self._consecutive_dispatch_failures == 0:
                return {"status": "ok"}
            return {
                "status": "degraded",
                "dispatch_failures": self._dispatch_failures,
                "consecutive_dispatch_failures": self._consecutive_dispatch_failures,
                "last_dispatch_error": dict(self._last_dispatch_error) if self._last_dispatch_error else None,
            }

    def _record_dispatch_outcome(self, repo: str, pr_number: int, head_sha: str, res: Any) -> str:
        act = res.get("action") if isinstance(res, dict) else None
        is_transient = isinstance(act, dict) and act.get("status") == "transient_rolled_back"
        is_failure = isinstance(act, dict) and (
            act.get("action") == "protocol_bug"
            or (act.get("action") == "error" and not is_transient)
            or act.get("is_bug") is True
        )
        if is_failure:
            err_type = str(act.get("bug_code") or act.get("action") or "error")
            self._record_dispatch_failure(
                repo, pr_number, head_sha, err_type, str(act.get("detail") or act.get("error") or "")
            )
        elif isinstance(res, dict) and not is_transient:
            with self._queued_lock:
                self._consecutive_dispatch_failures = 0
        return str(res.get("status")) if isinstance(res, dict) else type(res).__name__

    def _worker_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                self._queue.task_done()
                return
            repo, pr_number, head_sha = item
            try:
                if not self.stop_event.is_set():
                    res = self.dispatch_fn(repo, pr_number, head_sha)
                    status_str = self._record_dispatch_outcome(repo, pr_number, head_sha, res)
                    print(f"[owner-gate-http] dispatched {repo}#{pr_number}@{head_sha[:12]} status={status_str}", file=sys.stderr)
            except Exception as exc:
                self._record_dispatch_failure(repo, pr_number, head_sha, type(exc).__name__, str(exc))
                print(f"[owner-gate-http] WARNING: dispatch failed for {repo}#{pr_number}: {type(exc).__name__}: {exc}", file=sys.stderr)
            finally:
                with self._queued_lock:
                    self._queued_keys.discard((repo.lower(), pr_number, head_sha.lower()))
                self._queue.task_done()

    def start(self) -> None:
        cleanup_stale_inflight_locks(self.attempt_state_path)
        self._httpd = _ReusableThreadingHTTPServer((self.config.host, self.config.port), _OwnerGateTriggerHandler)
        self._httpd.trigger_owner = self
        for idx in range(self.config.max_workers):
            t = threading.Thread(target=self._worker_loop, name=f"owner-gate-http-worker-{idx}", daemon=True)
            t.start()
            self._workers.append(t)
        self._server_thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.2}, name="owner-gate-http-server", daemon=True)
        self._server_thread.start()
        host, port = self.server_address
        print(f"[owner-gate-http] listening on http://{host}:{port}/v1/owner-gate/trigger", file=sys.stderr)

    def stop(self, timeout_seconds: float = 5.0, *, deadline_monotonic: float | None = None) -> None:
        self.stop_event.set()
        deadline = (
            float(deadline_monotonic)
            if deadline_monotonic is not None
            else (time.monotonic() + max(0.0, float(timeout_seconds)))
        )
        if self._httpd is not None:
            for fn in (self._httpd.shutdown, self._httpd.server_close):
                try:
                    fn()
                except Exception:
                    pass
            self._httpd = None
        if self._server_thread is not None:
            self._server_thread.join(timeout=max(0.0, deadline - time.monotonic()))
            self._server_thread = None
        while True:
            try:
                dropped = self._queue.get_nowait()
            except queue.Empty:
                break
            if dropped is not None:
                with self._queued_lock:
                    self._queued_keys.discard((dropped[0].lower(), dropped[1], dropped[2].lower()))
            self._queue.task_done()
        for _ in self._workers:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
        for t in self._workers:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        self._workers.clear()
