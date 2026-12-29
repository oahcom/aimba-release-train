#!/usr/bin/env python3
"""Embedded and standalone multi-repo OIDC HTTP trigger for AIMBA Release Train Owner Gate (Issue #441, #521)."""
from __future__ import annotations

import argparse
import hmac
import json
import math
import os
import queue
import re
import sqlite3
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
except ImportError:  # pragma: no cover
    jwt = None  # type: ignore[assignment]
    RSAAlgorithm = None  # type: ignore[assignment]

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci._eval_concurrency_pool import (
    DEFAULT_EVAL_SLOTS_DB_PATH,
    DEFAULT_JTI_REPLAY_DB_PATH,
    EVAL_SLOTS_DB_PATH_ENV,
    EvalPoolConfig,
    EvalSlotConfigError,
    ISOLATED_REVIEW_RUNNER as _ISOLATED_REVIEW_RUNNER,
    OIDCJtiReplayStore,
    _JTI_RETENTION_MARGIN_SECONDS,
    _JWT_LEEWAY_SECONDS,
    _OUTCOME_SENTINEL,
    _parse_bounded_int as _pool_parse_bounded_int,
    acquire_eval_slot,
    make_isolated_pre_review_runner,
    resolve_eval_pool_config,
)
from scripts.ci._release_train_turbo_helpers import emit_aimba_health_v1, parse_bounded_float_env
from scripts.ci._release_train_turbo_lifecycle import current_cst_date as _default_current_cst_date
from scripts.ci._repo_profile_v2 import assert_readonly_comment_token_permissions, resolve_repo_github_token
from scripts.ci.owner_gate_state import OwnerReviewOutcome, PRGateAction, _comment_author_login, default_attempt_state_path, is_eligible_release_pr
from scripts.ci.pr_owner_gate import (
    _default_get_pr_comments,
    _default_post_pr_comment,
    _default_remove_retry_label,
    _default_rerun_failed_pr_gate,
    _default_run_owner_review,
    cleanup_stale_inflight_locks,
    evaluate_pr_owner_gate,
    is_owner_gate_inflight,
)
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.release_train_locking import resolve_optional_repo_profile, resolve_repo_trusted_logins
from scripts.ci.release_train_selection import BLOCKING_LABELS
from scripts.ci.release_train_signal_guard import ShutdownSignalGuard
from scripts.ci.repo_profile import DEFAULT_REPO_PROFILES_DIR, RepoProfile, load_all_repo_profiles

ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks"
JTI_REPLAY_DB_PATH_ENV = "AIMBA_OWNER_GATE_OIDC_JTI_DB_PATH"
HTTP_MAX_WORKERS_ENV = "AIMBA_OWNER_GATE_HTTP_MAX_WORKERS"
HTTP_MAX_QUEUE_ENV = "AIMBA_OWNER_GATE_HTTP_MAX_QUEUE"
HTTP_STOP_GRACE_ENV = "AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS"
PROFILES_DIR_ENV = "AIMBA_REPO_PROFILES_DIR"
LEGACY_PROFILES_DIR_ENV = "AIMBA_OWNER_GATE_PROFILES_DIR"
MULTI_REPO_ENV = "AIMBA_OWNER_GATE_MULTI_REPO"
ALLOWED_JOSE_HEADERS = frozenset({"alg", "kid", "typ", "x5t"})
MAX_BODY_BYTES = MAX_TOKEN_BYTES = 16384
MAX_WORKERS_BOUNDS = (1, 16)
MAX_QUEUE_BOUNDS = (4, 256)
STOP_GRACE_BOUNDS = (1.0, 120.0)
_CONTENT_LEN_RE = re.compile(r"^[0-9]{1,10}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _validate_pinned_jwks_url(raw: str | None) -> str:
    val = (raw or DEFAULT_JWKS_URL).strip()
    if val != DEFAULT_JWKS_URL:
        raise ValueError(f"AIMBA_OWNER_GATE_OIDC_JWKS_URL must be pinned to {DEFAULT_JWKS_URL}, got {val!r}")
    return val


def _parse_bounded_int(raw: str | None, *, name: str, default: int, lo: int, hi: int) -> int:
    try:
        return _pool_parse_bounded_int({name: raw or ""}, name, default, lo, hi)
    except EvalSlotConfigError as exc:
        raise ValueError(str(exc)) from exc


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


def _resolve_profiles_dir_env(eff: Mapping[str, str]) -> str:
    canonical = (eff.get(PROFILES_DIR_ENV) or "").strip()
    legacy = (eff.get(LEGACY_PROFILES_DIR_ENV) or "").strip()
    if canonical and legacy and canonical != legacy:
        raise ValueError(f"conflicting {PROFILES_DIR_ENV}={canonical!r} and deprecated {LEGACY_PROFILES_DIR_ENV}={legacy!r}")
    if legacy and not canonical:
        print(f"[owner-gate-http] WARNING: {LEGACY_PROFILES_DIR_ENV} is deprecated; use {PROFILES_DIR_ENV}", file=sys.stderr)
        return legacy
    return canonical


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
    stop_grace_seconds: float = 25.0
    attempt_state_path: Path | None = None
    multi_repo_mode: bool = False
    profiles_dir: Path | None = None
    jti_replay_db_path: Path = Path(DEFAULT_JTI_REPLAY_DB_PATH)
    eval_slots_db_path: Path = Path(DEFAULT_EVAL_SLOTS_DB_PATH)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "OwnerGateHttpTriggerConfig":
        eff = os.environ if env is None else env
        host = (eff.get("AIMBA_OWNER_GATE_HTTP_HOST") or "127.0.0.1").strip()
        if host not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(f"AIMBA_OWNER_GATE_HTTP_HOST must be loopback, got {host!r}")
        port = _parse_bounded_int(eff.get("AIMBA_OWNER_GATE_HTTP_PORT"), name="AIMBA_OWNER_GATE_HTTP_PORT", default=8794, lo=0, hi=65535)
        repo = (eff.get("AIMBA_OWNER_GATE_OIDC_ALLOWED_REPO") or "oahcom/AiMemoryBrainArchitecture").strip()
        owner = (eff.get("AIMBA_OWNER_GATE_OIDC_ALLOWED_OWNER") or repo.split("/", 1)[0]).strip()
        wf = (eff.get("AIMBA_OWNER_GATE_OIDC_WORKFLOW_PATH") or ".github/workflows/owner-gate-oidc-trigger.yml").strip().lstrip("/")
        aud = (eff.get("AIMBA_OWNER_GATE_OIDC_AUDIENCE") or "https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger").strip()
        raw_pdir = _resolve_profiles_dir_env(eff)
        multi_repo = bool(raw_pdir) or (eff.get(MULTI_REPO_ENV) or "").strip().lower() in _TRUTHY
        profiles_dir = Path(raw_pdir) if raw_pdir else (DEFAULT_REPO_PROFILES_DIR if multi_repo else None)
        jti_db = Path((eff.get(JTI_REPLAY_DB_PATH_ENV) or "").strip() or DEFAULT_JTI_REPLAY_DB_PATH)
        slots_db = Path((eff.get(EVAL_SLOTS_DB_PATH_ENV) or "").strip() or DEFAULT_EVAL_SLOTS_DB_PATH)
        if env is not None:
            grace_raw = (eff.get(HTTP_STOP_GRACE_ENV) or "").strip()
            stop_grace = float(grace_raw) if grace_raw else 25.0
            if not math.isfinite(stop_grace) or not (STOP_GRACE_BOUNDS[0] <= stop_grace <= STOP_GRACE_BOUNDS[1]):
                raise ValueError(f"{HTTP_STOP_GRACE_ENV}={stop_grace!r} out of bounds {STOP_GRACE_BOUNDS}")
        else:
            stop_grace = parse_bounded_float_env(HTTP_STOP_GRACE_ENV, 25.0, min_value=STOP_GRACE_BOUNDS[0], max_value=STOP_GRACE_BOUNDS[1])
        return cls(
            host=host, port=port, audience=aud, allowed_repository=repo, allowed_owner=owner,
            allowed_workflow_path=wf, jwks_url=_validate_pinned_jwks_url(eff.get("AIMBA_OWNER_GATE_OIDC_JWKS_URL")),
            max_workers=_parse_bounded_int(eff.get(HTTP_MAX_WORKERS_ENV), name=HTTP_MAX_WORKERS_ENV, default=4, lo=MAX_WORKERS_BOUNDS[0], hi=MAX_WORKERS_BOUNDS[1]),
            max_queue_size=_parse_bounded_int(eff.get(HTTP_MAX_QUEUE_ENV), name=HTTP_MAX_QUEUE_ENV, default=64, lo=MAX_QUEUE_BOUNDS[0], hi=MAX_QUEUE_BOUNDS[1]),
            stop_grace_seconds=stop_grace,
            attempt_state_path=(Path(raw_state) if (raw_state := (eff.get("AIMBA_OWNER_GATE_ATTEMPT_STATE_PATH") or "").strip()) else None),
            multi_repo_mode=multi_repo, profiles_dir=profiles_dir,
            jti_replay_db_path=jti_db, eval_slots_db_path=slots_db,
        )

    def workflow_ref_pattern(self) -> re.Pattern[str]:
        return re.compile(r"\A" + re.escape(self.allowed_repository) + r"/" + re.escape(self.allowed_workflow_path) + r"@refs/pull/([0-9]+)/merge\Z")


class JWKSCache:
    def __init__(self, url: str, timeout: float = 5.0, ttl: float = 3600.0, *, opener: Callable[..., Any] | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        self.url, self.timeout, self.ttl = url, timeout, ttl
        self.opener, self.clock = opener or _open_pinned_url, clock
        self.lock, self.keys, self.expires, self.last_unknown_refresh = threading.Lock(), {}, 0.0, -math.inf

    def _parse_jwks_items(self, items: Any) -> dict[str, Any]:
        if not isinstance(items, list) or not items or len(items) > 100:
            raise ValueError("invalid jwks")
        parsed: dict[str, Any] = {}
        forbidden = {"d", "p", "q", "dp", "dq", "qi", "oth"}
        for item in items:
            if not (isinstance(item, dict) and item.get("kty") == "RSA" and item.get("use", "sig") == "sig"
                    and item.get("alg", "RS256") == "RS256" and isinstance(item.get("kid"), str)
                    and 0 < len(item["kid"]) <= 256 and not (set(item) & forbidden)):
                continue
            kid = item["kid"]
            if kid in parsed:
                raise ValueError("duplicate kid")
            key = RSAAlgorithm.from_jwk(json.dumps(item))
            if key.key_size < 2048:
                raise ValueError("weak RSA key")
            parsed[kid] = key
        if not parsed:
            raise ValueError("no signing keys")
        return parsed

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
            parsed = self._parse_jwks_items(json.loads(raw).get("keys"))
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


def _decode_verified_jwt(token: str, config: OwnerGateHttpTriggerConfig, jwks: JWKSCache, *, required_claims: Sequence[str]) -> dict[str, Any]:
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
            token, key=jwks.get(hdr["kid"]), algorithms=["RS256"], audience=config.audience, issuer=ISSUER, leeway=_JWT_LEEWAY_SECONDS,
            options={"require": list(required_claims)},
        )
    except OIDCError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise OIDCError("OIDC_TOKEN_EXPIRED") from exc
    except Exception as exc:
        raise OIDCError("OIDC_TOKEN_INVALID") from exc
    if not isinstance(claims.get("aud"), str) or claims.get("aud") != config.audience:
        raise OIDCError("OIDC_TOKEN_INVALID")
    return claims


def _verify_multi_repo_claims(
    claims: Mapping[str, Any], profile: RepoProfile, *, payload_github_sha: str | None = None,
) -> int:
    v2 = getattr(profile, "v2_ext", None)
    if v2 is None or v2.oidc_trigger.enabled is not True:
        raise OIDCError("OIDC_REPO_NOT_ENABLED")
    if not v2.pre_review_only and profile.enabled is not True:
        raise OIDCError("OIDC_REPO_NOT_ENABLED")
    expected_repo = profile.repo
    expected_owner = expected_repo.split("/", 1)[0]
    if claims.get("repository") != expected_repo or claims.get("repository_owner") != expected_owner:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    jti = claims.get("jti")
    if not isinstance(jti, str) or not (1 <= len(jti) <= 256) or any(ord(c) < 32 or ord(c) == 127 for c in jti):
        raise OIDCError("OIDC_TOKEN_INVALID")
    claim_sha = str(claims.get("sha") or "").strip().lower()
    if not _HEX40_RE.fullmatch(claim_sha):
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    if payload_github_sha is not None and not hmac.compare_digest(claim_sha, payload_github_sha.strip().lower()):
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    job_re = re.compile(r"\A" + re.escape(v2.oidc_trigger.reusable_workflow_ref_prefix) + r"[0-9a-f]{40}\Z")
    wf_ref_re = re.compile(r"\A" + re.escape(expected_repo) + r"/" + re.escape(v2.oidc_trigger.caller_workflow_path) + r"@refs/pull/([0-9]+)/merge\Z")
    job_wf = claims.get("job_workflow_ref")
    wf_ref = claims.get("workflow_ref")
    if not (isinstance(job_wf, str) and job_re.fullmatch(job_wf)):
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    match = wf_ref_re.fullmatch(wf_ref) if isinstance(wf_ref, str) else None
    if match is None:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    token_pr = int(match.group(1))
    if token_pr <= 0:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    if claims.get("ref") != f"refs/pull/{token_pr}/merge":
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    return token_pr


def verify_oidc_token(
    token: str,
    config: OwnerGateHttpTriggerConfig,
    jwks: JWKSCache,
    *,
    profile: RepoProfile | None = None,
    payload_github_sha: str | None = None,
) -> tuple[dict[str, Any], int]:
    if profile is not None or config.multi_repo_mode:
        if profile is None:
            raise OIDCError("OIDC_REPO_NOT_ENABLED")
        claims = _decode_verified_jwt(
            token, config, jwks,
            required_claims=("iss", "aud", "exp", "nbf", "iat", "jti", "sha", "ref", "repository", "repository_owner", "job_workflow_ref", "workflow_ref"),
        )
        return claims, _verify_multi_repo_claims(claims, profile, payload_github_sha=payload_github_sha)
    claims = _decode_verified_jwt(
        token, config, jwks,
        required_claims=("iss", "aud", "exp", "nbf", "iat", "repository", "repository_owner", "job_workflow_ref"),
    )
    wf_ref = claims.get("job_workflow_ref")
    match = config.workflow_ref_pattern().fullmatch(wf_ref) if isinstance(wf_ref, str) else None
    if claims.get("repository") != config.allowed_repository or claims.get("repository_owner") != config.allowed_owner or not match:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    token_pr = int(match.group(1))
    if token_pr <= 0:
        raise OIDCError("OIDC_CLAIM_MISMATCH")
    return claims, token_pr


def _gh_env_with_token(token: str | None, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    if token is None:
        return build_github_git_env(dict(base_env) if base_env is not None else None)
    eff = dict(os.environ if base_env is None else base_env)
    eff["GH_TOKEN"] = token
    eff["GITHUB_TOKEN"] = token
    return build_github_git_env(eff, token=token)


def _default_fetch_single_pr(repo: str, pr_number: int, *, github_token: str | None = None, base_env: Mapping[str, str] | None = None) -> dict[str, Any]:
    fields = "number,title,url,state,isDraft,baseRefName,baseRefOid,headRefName,headRefOid,isCrossRepository,author,labels,mergeable,mergeStateStatus"
    proc = subprocess.run(
        ["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", fields],
        capture_output=True, text=True, timeout=30, check=False, env=_gh_env_with_token(github_token, base_env),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr view failed for {repo}#{pr_number}: {(proc.stderr or proc.stdout or proc.returncode)!s}"[:300])
    data = json.loads(proc.stdout)
    if not isinstance(data, dict):
        raise RuntimeError(f"Unexpected gh pr view JSON for {repo}#{pr_number}")
    return data


def _token_scoped_get_comments(repo: str, pr_number: int, *, token: str, base_env: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr_number}/comments?per_page=100"],
        capture_output=True, text=True, timeout=30, check=False, env=_gh_env_with_token(token, base_env),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api comments failed for {repo}#{pr_number}: {(proc.stderr or proc.stdout or proc.returncode)!s}"[:300])
    parsed = json.loads(proc.stdout or "[]")
    return [item for page in (parsed if isinstance(parsed, list) else []) for item in (page if isinstance(page, list) else [page]) if isinstance(item, dict)]


def _token_scoped_post_comment(repo: str, pr_number: int, body: str, *, token: str, base_env: Mapping[str, str] | None = None) -> None:
    proc = subprocess.run(
        ["gh", "api", "-X", "POST", f"repos/{repo}/issues/{pr_number}/comments", "--input", "-"],
        input=json.dumps({"body": body}), capture_output=True, text=True, timeout=30, check=False,
        env=_gh_env_with_token(token, base_env),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api post comment failed for {repo}#{pr_number}: {(proc.stderr or proc.stdout or proc.returncode)!s}"[:300])


def _is_future_release_branch(base_ref: str, *, today_cst: str) -> bool:
    if not base_ref.startswith("release/"):
        return False
    branch_date = base_ref[len("release/"):]
    return len(branch_date) == 10 and branch_date > today_cst


def _resolve_dispatch_eval_pool_config(attempt_state_path: Path | None, eval_slots_db_path: Path | None, env: Mapping[str, str] | None) -> EvalPoolConfig:
    base_env = dict(os.environ if env is None else env)
    if eval_slots_db_path is not None:
        base_env[EVAL_SLOTS_DB_PATH_ENV] = str(eval_slots_db_path)
    elif not (base_env.get(EVAL_SLOTS_DB_PATH_ENV) or "").strip() and attempt_state_path is not None:
        base_env[EVAL_SLOTS_DB_PATH_ENV] = str(Path(attempt_state_path).parent / "eval_slots.sqlite3")
    return resolve_eval_pool_config(base_env)


def _make_isolated_pre_review_runner(ro_tok: str, base_env: Mapping[str, str] | None) -> Callable[..., OwnerReviewOutcome]:
    ro_env = _gh_env_with_token(ro_tok, base_env)
    ro_env.pop("AIMBA_PRE_REVIEW_ONLY_GH_TOKEN", None)
    return make_isolated_pre_review_runner(
        ro_env, repo_root_mod=_REPO_ROOT, ci_dir=_CI_DIR,
        runner_code_fn=lambda: _ISOLATED_REVIEW_RUNNER, base_env=base_env,
    )


def _apply_pre_review_only_policy(
    clean_repo: str,
    profile: RepoProfile,
    *,
    env: Mapping[str, str] | None,
    permission_verifier: Callable[[str, str], None] | None,
    fetch_pr_fn: Callable[[str, int], Mapping[str, Any]],
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]],
    post_comment_fn: Callable[[str, int, str], None],
    run_owner_review_fn: Callable[..., OwnerReviewOutcome],
) -> tuple[Callable[[str, int], Mapping[str, Any]], Callable[[str, int], Sequence[Mapping[str, Any]]], Callable[[str, int, str], None], Callable[..., int], Callable[[str, int], None], Callable[..., OwnerReviewOutcome]]:
    verifier = permission_verifier or assert_readonly_comment_token_permissions
    ro_tok = resolve_repo_github_token(clean_repo, profile, env=env, permission_verifier=verifier)
    eff_fetch = (lambda r, n: _default_fetch_single_pr(r, n, github_token=ro_tok, base_env=env)) if fetch_pr_fn is _default_fetch_single_pr else fetch_pr_fn
    eff_comments = (lambda r, n: _token_scoped_get_comments(r, n, token=ro_tok, base_env=env)) if get_comments_fn is _default_get_pr_comments else get_comments_fn
    eff_post = (lambda r, n, b: _token_scoped_post_comment(r, n, b, token=ro_tok, base_env=env)) if post_comment_fn is _default_post_pr_comment else post_comment_fn
    eff_review = _make_isolated_pre_review_runner(ro_tok, env) if run_owner_review_fn is _default_run_owner_review else run_owner_review_fn

    def _suppressed_rerun(*_args: Any, **_kwargs: Any) -> int:
        print(f"[owner-gate-http] pre_review_only write suppressed: rerun skipped for {clean_repo}", file=sys.stderr)
        return 0

    def _suppressed_remove_label(repo_arg: str, pr_arg: int) -> None:
        print(f"[owner-gate-http] pre_review_only write suppressed: remove-label skipped for {repo_arg}#{pr_arg}", file=sys.stderr)

    return eff_fetch, eff_comments, eff_post, _suppressed_rerun, _suppressed_remove_label, eff_review


_BLOCKING_LABELS_LOWER = frozenset(lb.strip().lower() for lb in BLOCKING_LABELS)


def _pr_label_names_lower(pr: Mapping[str, Any]) -> frozenset[str]:
    return frozenset(
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
        if (isinstance(lbl, Mapping) and lbl.get("name")) or (isinstance(lbl, str) and lbl.strip())
    )


def _is_dispatch_pr_eligible(
    pr: Mapping[str, Any], *, clean_repo: str, profile: RepoProfile | None,
    trusted: frozenset[str], active_release_branch: str | None, current_cst_date_fn: Callable[[], str],
) -> bool:
    base_ref = str(pr.get("baseRefName") or "").strip()
    if profile is not None:
        if not re.search(profile.merge_strategy.target_branch_pattern, base_ref):
            return False
        if bool(pr.get("isDraft") or pr.get("draft")) or bool(pr.get("isCrossRepository")):
            return False
        if profile.merge_strategy.mode == "single_pr_squash":
            if _pr_label_names_lower(pr) & _BLOCKING_LABELS_LOWER:
                return False
            return _comment_author_login(pr) in trusted
    if not is_eligible_release_pr(pr, active_release_branch=active_release_branch, trusted_logins=trusted):
        return False
    return not (active_release_branch is None and _is_future_release_branch(base_ref, today_cst=current_cst_date_fn()))


def dispatch_single_pr_owner_gate(
    *, repo: str, pr_number: int, head_sha: str, repo_root: Path, eval_cmd: str,
    session_db: Path | str | None = None, attempt_state_path: Path | None = None, trusted_logins: Sequence[str] | None = None,
    active_release_branch: str | None = None,
    profile: RepoProfile | None = None,
    eval_slots_db_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    permission_verifier: Callable[[str, str], None] | None = None,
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
    clean_repo, clean_sha = (repo or "").strip(), (head_sha or "").strip().lower()
    if not _REPO_RE.fullmatch(clean_repo) or isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0 or not _HEX40_RE.fullmatch(clean_sha):
        raise ValueError(f"Invalid trigger inputs: repo={repo!r} pr={pr_number!r} sha={head_sha!r}")
    eff_prof = profile if profile is not None else resolve_optional_repo_profile(clean_repo)
    eff_state_path = attempt_state_path if attempt_state_path is not None else (
        Path(eff_prof.state_isolation.attempt_state_file) if eff_prof is not None else default_attempt_state_path()
    )
    if is_owner_gate_inflight(clean_repo, pr_number, clean_sha, attempt_state_path=eff_state_path):
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "in_progress", "deduped": True}
    eff_fetch, eff_comments, eff_post, eff_rerun, eff_remove, eff_review = fetch_pr_fn, get_comments_fn, post_comment_fn, rerun_pr_gate_fn, remove_retry_label_fn, run_owner_review_fn
    if eff_prof is not None and getattr(eff_prof, "v2_ext", None) is not None and eff_prof.v2_ext.pre_review_only:
        eff_fetch, eff_comments, eff_post, eff_rerun, eff_remove, eff_review = _apply_pre_review_only_policy(
            clean_repo, eff_prof, env=env, permission_verifier=permission_verifier,
            fetch_pr_fn=fetch_pr_fn, get_comments_fn=get_comments_fn, post_comment_fn=post_comment_fn,
            run_owner_review_fn=run_owner_review_fn,
        )
    pr = dict(eff_fetch(clean_repo, pr_number))
    pr_state = str(pr.get("state") or "").strip().upper()
    if pr_state != "OPEN":
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "skipped_not_open", "pr_state": pr_state, "deduped": False}
    live_head = str(pr.get("headRefOid") or "").strip().lower()
    if live_head != clean_sha:
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "live_head_sha": live_head, "status": "stale_head", "deduped": False}
    trusted = resolve_repo_trusted_logins(clean_repo, trusted_logins, profile=eff_prof)
    if not _is_dispatch_pr_eligible(
        pr, clean_repo=clean_repo, profile=eff_prof, trusted=trusted,
        active_release_branch=active_release_branch, current_cst_date_fn=current_cst_date_fn,
    ):
        return {"repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "status": "ineligible_pr", "deduped": False}
    repo_root = _ensure_dispatch_repo_root(clean_repo, eff_prof, repo_root, run_owner_review_fn=run_owner_review_fn, env=env, permission_verifier=permission_verifier, stop_requested_fn=stop_requested_fn)
    pool_cfg = _resolve_dispatch_eval_pool_config(eff_state_path, eval_slots_db_path, env)
    with acquire_eval_slot(clean_repo, owner_label=f"pr#{pr_number}", config=pool_cfg, stop_requested_fn=stop_requested_fn) as eval_lease:
        eff_stop = (lambda: bool(stop_requested_fn()) or eval_lease.lease_lost.is_set()) if stop_requested_fn is not None else eval_lease.lease_lost.is_set
        action: PRGateAction = evaluate_pr_owner_gate(
            clean_repo, pr, comments=list(eff_comments(clean_repo, pr_number)), trusted_logins=trusted, eval_cmd=eval_cmd,
            repo_root=repo_root, attempt_state_path=eff_state_path,
            run_owner_review_fn=eff_review, post_comment_fn=eff_post, rerun_pr_gate_fn=eff_rerun,
            remove_retry_label_fn=eff_remove, stop_requested_fn=eff_stop, session_db=session_db,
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

    def _send_json(self, code: int, payload: Mapping[str, Any], *, extra_headers: Mapping[str, str] | None = None) -> None:
        if getattr(self, "request_version", None) == "HTTP/0.9":
            self.request_version = self.protocol_version
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(code)
        for hk, hv in (("Content-Type", "application/json"), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("Connection", "close"), *(extra_headers.items() if extra_headers else ())):
            self.send_header(hk, hv)
        self.end_headers()
        if getattr(self, "command", None) != "HEAD" and code not in (204, 304):
            self.wfile.write(body)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self._send_json(code, {"error": message or "HTTP_ERROR"})

    def _mna(self) -> None:
        self._send_json(405, {"error": "METHOD_NOT_ALLOWED"}, extra_headers={"Allow": "GET" if self.path == "/healthz" else ("POST" if self.path == "/v1/owner-gate/trigger" else "GET, POST")})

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

    def _read_trigger_payload(self, length: int, *, require_github_sha: bool) -> tuple[tuple[str, int, str, str | None] | None, tuple[int, str] | None]:
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return None, (400, "INVALID_JSON")
        if not isinstance(payload, dict):
            return None, (400, "INVALID_PAYLOAD")
        repo, pr_num, sha = str(payload.get("repo") or "").strip(), payload.get("pr_number"), str(payload.get("head_sha") or "").strip().lower()
        gh_sha_raw = payload.get("github_sha")
        gh_sha = str(gh_sha_raw).strip().lower() if isinstance(gh_sha_raw, str) and gh_sha_raw.strip() else None
        if not _REPO_RE.fullmatch(repo) or isinstance(pr_num, bool) or not isinstance(pr_num, int) or pr_num <= 0 or not _HEX40_RE.fullmatch(sha):
            return None, (400, "INVALID_PAYLOAD")
        if (require_github_sha and gh_sha is None) or (gh_sha is not None and not _HEX40_RE.fullmatch(gh_sha)):
            return None, (400, "INVALID_PAYLOAD")
        return (repo, pr_num, sha, gh_sha), None

    def _handle_oidc_error(self, exc: OIDCError) -> None:
        status = 503 if exc.code in ("OIDC_JWKS_UNAVAILABLE", "OIDC_JWT_UNAVAILABLE") else (
            403 if exc.code in ("OIDC_CLAIM_MISMATCH", "OIDC_REPO_NOT_ENABLED") else 401
        )
        self._send_json(status, {"error": exc.code})

    def _claim_jti_or_error(self, owner: "OwnerGateHttpTriggerServer", jti_raw: Any, repo: str, exp: Any) -> bool:
        if not isinstance(jti_raw, str) or not (1 <= len(jti_raw) <= 256) or any(ord(c) < 32 or ord(c) == 127 for c in jti_raw):
            self._send_json(401, {"error": "OIDC_TOKEN_INVALID"}); return False
        try:
            claimed = owner.jti_store.claim(jti_raw, repo, exp)
        except Exception:
            self._send_json(503, {"error": "OIDC_JTI_STORE_UNAVAILABLE"}); return False
        if not claimed:
            self._send_json(401, {"error": "OIDC_TOKEN_REPLAYED"}); return False
        return True

    def _post_multi_repo_v1_legacy(self, owner: "OwnerGateHttpTriggerServer", claims: Mapping[str, Any], profile: RepoProfile, length: int) -> None:
        wf_ref = claims.get("job_workflow_ref")
        match = owner.config.workflow_ref_pattern().fullmatch(wf_ref) if isinstance(wf_ref, str) else None
        if claims.get("repository_owner") != owner.config.allowed_owner or match is None or int(match.group(1)) <= 0:
            return self._send_json(403, {"error": "OIDC_CLAIM_MISMATCH"})
        parsed, err = self._read_trigger_payload(length, require_github_sha=False)
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        assert parsed is not None
        repo, pr_num, sha, _gh_sha = parsed
        if repo != profile.repo or pr_num != int(match.group(1)):
            return self._send_json(403, {"error": "OIDC_PAYLOAD_MISMATCH"})
        if not self._claim_jti_or_error(owner, claims.get("jti"), repo, claims["exp"]):
            return
        code, resp = owner.enqueue(repo, pr_num, sha)
        self._send_json(code, resp)

    def _post_multi_repo(self, owner: "OwnerGateHttpTriggerServer", token: str, length: int) -> None:
        try:
            claims = _decode_verified_jwt(
                token, owner.config, owner.jwks,
                required_claims=("iss", "aud", "exp", "nbf", "iat", "repository", "repository_owner", "job_workflow_ref"),
            )
        except OIDCError as exc:
            return self._handle_oidc_error(exc)
        jwt_prof = owner.lookup_profile(str(claims.get("repository") or ""))
        if jwt_prof is not None and getattr(jwt_prof, "v2_ext", None) is None and jwt_prof.enabled is True and jwt_prof.repo == owner.config.allowed_repository:
            return self._post_multi_repo_v1_legacy(owner, claims, jwt_prof, length)
        if any(k not in claims for k in ("jti", "sha", "ref", "workflow_ref")):
            return self._send_json(401, {"error": "OIDC_TOKEN_INVALID"})
        parsed, err = self._read_trigger_payload(length, require_github_sha=True)
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        assert parsed is not None
        repo, pr_num, sha, gh_sha = parsed
        profile = owner.lookup_profile(repo)
        if profile is None:
            return self._send_json(403, {"error": "OIDC_REPO_NOT_ENABLED"})
        try:
            token_pr = _verify_multi_repo_claims(claims, profile, payload_github_sha=gh_sha)
        except OIDCError as exc:
            return self._handle_oidc_error(exc)
        if repo != profile.repo or pr_num != token_pr:
            return self._send_json(403, {"error": "OIDC_PAYLOAD_MISMATCH"})
        if not self._claim_jti_or_error(owner, claims["jti"], repo, claims["exp"]):
            return
        code, resp = owner.enqueue(repo, pr_num, sha)
        self._send_json(code, resp)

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
        token = auth[7:].strip()
        if owner.config.multi_repo_mode:
            return self._post_multi_repo(owner, token, length)
        try:
            claims, token_pr = verify_oidc_token(token, owner.config, owner.jwks)
        except OIDCError as exc:
            return self._handle_oidc_error(exc)
        parsed, err = self._read_trigger_payload(length, require_github_sha=False)
        if err is not None:
            return self._send_json(err[0], {"error": err[1]})
        assert parsed is not None
        repo, pr_num, sha, _gh_sha = parsed
        if repo != owner.config.allowed_repository or pr_num != token_pr:
            return self._send_json(403, {"error": "OIDC_PAYLOAD_MISMATCH"})
        if owner.jti_store is not None and "jti" in claims:
            try:
                if not owner.jti_store.claim(str(claims["jti"]), repo, claims["exp"]):
                    return self._send_json(401, {"error": "OIDC_TOKEN_REPLAYED"})
            except Exception:
                return self._send_json(503, {"error": "OIDC_JTI_STORE_UNAVAILABLE"})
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
        profiles: Mapping[str, RepoProfile] | None = None,
        jti_store: OIDCJtiReplayStore | None = None,
        env: Mapping[str, str] | None = None,
        permission_verifier: Callable[[str, str], None] | None = None,
    ) -> None:
        self.config, self.dispatch_fn = config, dispatch_fn
        self.env, self.permission_verifier = env, permission_verifier
        self.attempt_state_path = (
            attempt_state_path
            if attempt_state_path is not None
            else (config.attempt_state_path if config.attempt_state_path is not None else default_attempt_state_path())
        )
        if profiles is not None:
            self.profiles: dict[str, RepoProfile] = {k.lower(): v for k, v in profiles.items()}
        elif config.multi_repo_mode:
            loaded = load_all_repo_profiles(config.profiles_dir or DEFAULT_REPO_PROFILES_DIR)
            self.profiles = {p.repo.lower(): p for p in loaded}
        else:
            self.profiles = {}
        self.jti_store = jti_store if jti_store is not None else OIDCJtiReplayStore(config.jti_replay_db_path)
        self.jwks = jwks or JWKSCache(config.jwks_url, timeout=config.jwks_timeout_seconds, ttl=config.jwks_ttl_seconds)
        self.stop_event = stop_event or threading.Event()
        self._queue: queue.Queue[tuple[str, int, str] | None] = queue.Queue(maxsize=config.max_queue_size)
        self._queued_lock, self._queued_keys = threading.Lock(), set()
        self._dispatch_failures = 0
        self._consecutive_dispatch_failures = 0
        self._last_dispatch_error: dict[str, Any] | None = None
        self._workers: list[threading.Thread] = []
        self._httpd: _ReusableThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None

    def lookup_profile(self, repo: str) -> RepoProfile | None:
        return self.profiles.get((repo or "").strip().lower())

    def _attempt_state_path_for(self, repo: str) -> Path:
        prof = self.lookup_profile(repo)
        if prof is not None and self.config.multi_repo_mode:
            return Path(prof.state_isolation.attempt_state_file)
        return self.attempt_state_path

    @property
    def server_address(self) -> tuple[str, int]:
        if self._httpd is None:
            return (self.config.host, self.config.port)
        return (str(self._httpd.server_address[0]), int(self._httpd.server_address[1]))

    def enqueue(self, repo: str, pr_number: int, head_sha: str) -> tuple[int, dict[str, Any]]:
        sha, key = head_sha.lower(), (repo.lower(), pr_number, head_sha.lower())
        state_path = self._attempt_state_path_for(repo)
        with self._queued_lock:
            if is_owner_gate_inflight(repo, pr_number, sha, attempt_state_path=state_path) or key in self._queued_keys:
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
            self._last_dispatch_error = {"repo": repo, "pr_number": pr_number, "head_sha": head_sha[:12], "error_type": str(error_type), "message": safe_msg}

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
            self._record_dispatch_failure(repo, pr_number, head_sha, err_type, str(act.get("detail") or act.get("error") or ""))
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
        if self.config.multi_repo_mode:
            verifier = self.permission_verifier or assert_readonly_comment_token_permissions
            seen: set[Path] = set()
            for prof in self.profiles.values():
                if getattr(prof, "v2_ext", None) is not None and prof.v2_ext.pre_review_only and prof.v2_ext.oidc_trigger.enabled:
                    resolve_repo_github_token(prof.repo, prof, env=self.env, permission_verifier=verifier)
                sp = Path(prof.state_isolation.attempt_state_file)
                if sp not in seen:
                    cleanup_stale_inflight_locks(sp)
                    seen.add(sp)
        else:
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
        deadline = float(deadline_monotonic) if deadline_monotonic is not None else (time.monotonic() + max(0.0, float(timeout_seconds)))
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


def _ensure_dispatch_repo_root(repo: str, prof: RepoProfile | None, repo_root: Path, *, run_owner_review_fn: Any, env: Mapping[str, str] | None, permission_verifier: Callable[[str, str], None] | None, stop_requested_fn: Callable[[], bool] | None) -> Path:
    if run_owner_review_fn is not _default_run_owner_review or prof is None:
        return repo_root
    from scripts.ci import _release_train_turbo_helpers as _th
    v2 = getattr(prof, "v2_ext", None)
    if v2 is None:
        return _th.ensure_managed_target_repo(repo, target_dir=repo_root, env=env, stop_requested_fn=stop_requested_fn)
    clone_env = dict(os.environ if env is None else env)
    clone_env.pop("AIMBA_GIT_REFERENCE_REPO", None)
    if v2.pre_review_only:
        ro_tok = resolve_repo_github_token(repo, prof, env=env, permission_verifier=permission_verifier)
        clone_env.pop("AIMBA_PRE_REVIEW_ONLY_GH_TOKEN", None)
        clone_env["GH_TOKEN"] = clone_env["GITHUB_TOKEN"] = ro_tok
    return _th.ensure_managed_target_repo(repo, target_dir=repo_root, reference_repo=v2.git_mirror_path, env=clone_env, stop_requested_fn=stop_requested_fn)


def _resolve_cli_repo_root(repo: str, prof: RepoProfile | None, cfg: OwnerGateHttpTriggerConfig, eff_env: Mapping[str, str]) -> Path:
    if not cfg.multi_repo_mode:
        return Path(prof.v2_ext.sync_repo_dir) if (prof is not None and prof.v2_ext is not None) else Path(_REPO_ROOT)
    if prof is not None and prof.v2_ext is not None and str(prof.v2_ext.sync_repo_dir or "").strip():
        return Path(prof.v2_ext.sync_repo_dir)
    if prof is not None and prof.v2_ext is None and prof.enabled is True and prof.repo == cfg.allowed_repository:
        raw_sync = (eff_env.get("AIMBA_SYNC_REPO_DIR") or "").strip()
        if raw_sync:
            return Path(raw_sync)
        state_dir = (eff_env.get("AIMBA_STATE_DIR") or "/var/lib/aimba-release-train").strip() or "/var/lib/aimba-release-train"
        return Path(state_dir) / "aimba-sync-repo"
    raise ValueError(f"Multi-repo dispatch requires v2 profile with sync_repo_dir (or allowed legacy v1) for {repo!r}")


def _build_cli_dispatch_fn(
    cfg: OwnerGateHttpTriggerConfig, *, eval_cmd: str, session_db: str | None,
    profiles: Mapping[str, RepoProfile], guard: ShutdownSignalGuard,
    env: Mapping[str, str] | None = None,
) -> Callable[[str, int, str], dict[str, Any]]:
    eff_env = dict(os.environ if env is None else env)
    if cfg.profiles_dir is not None:
        eff_env["AIMBA_REPO_PROFILES_DIR"] = str(cfg.profiles_dir)

    def _dispatch(repo: str, pr_number: int, head_sha: str) -> dict[str, Any]:
        prof = profiles.get(repo.lower())
        repo_root = _resolve_cli_repo_root(repo, prof, cfg, eff_env)
        state_path = Path(prof.state_isolation.attempt_state_file) if (prof is not None and cfg.multi_repo_mode) else cfg.attempt_state_path
        return dispatch_single_pr_owner_gate(
            repo=repo, pr_number=pr_number, head_sha=head_sha,
            repo_root=repo_root, eval_cmd=eval_cmd, session_db=session_db,
            attempt_state_path=state_path, profile=prof, eval_slots_db_path=cfg.eval_slots_db_path,
            env=eff_env,
            stop_requested_fn=guard.is_cancelled,
            shutdown_deadline_fn=lambda: (time.monotonic() + guard.remaining_cleanup_budget()) if guard.is_cancelled() else None,
            abort_grace_seconds=cfg.stop_grace_seconds,
        )
    return _dispatch


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone multi-repo OIDC HTTP trigger for AIMBA Release Train")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--profiles-dir", default=None)
    parser.add_argument("--multi-repo", action="store_true")
    parser.add_argument("--audience", default=None)
    parser.add_argument("--eval-cmd", default="")
    parser.add_argument("--session-db", default=None)
    parser.add_argument("--jti-db", default=None)
    parser.add_argument("--eval-slots-db", default=None)
    parser.add_argument("--max-workers", type=int, default=None)
    parser.add_argument("--max-queue", type=int, default=None)
    parser.add_argument("--stop-grace-seconds", type=float, default=None)
    args = parser.parse_args(argv)
    eff_env = dict(os.environ)
    overrides = (
        ("AIMBA_OWNER_GATE_HTTP_HOST", args.host),
        ("AIMBA_OWNER_GATE_HTTP_PORT", None if args.port is None else str(args.port)),
        (PROFILES_DIR_ENV, args.profiles_dir),
        ("AIMBA_OWNER_GATE_OIDC_AUDIENCE", args.audience),
        (JTI_REPLAY_DB_PATH_ENV, args.jti_db),
        (EVAL_SLOTS_DB_PATH_ENV, args.eval_slots_db),
        (HTTP_MAX_WORKERS_ENV, None if args.max_workers is None else str(args.max_workers)),
        (HTTP_MAX_QUEUE_ENV, None if args.max_queue is None else str(args.max_queue)),
        (HTTP_STOP_GRACE_ENV, None if args.stop_grace_seconds is None else str(args.stop_grace_seconds)),
    )
    for k, v in overrides:
        if v is not None:
            eff_env[k] = v
    if args.profiles_dir is not None:
        eff_env.pop(LEGACY_PROFILES_DIR_ENV, None)
    if args.multi_repo:
        eff_env[MULTI_REPO_ENV] = "1"
    cfg = OwnerGateHttpTriggerConfig.from_env(eff_env)
    with ShutdownSignalGuard(cleanup_budget_seconds=cfg.stop_grace_seconds) as guard:
        profiles = {p.repo.lower(): p for p in load_all_repo_profiles(cfg.profiles_dir or DEFAULT_REPO_PROFILES_DIR)} if cfg.multi_repo_mode else {}
        if cfg.profiles_dir is not None:
            eff_env["AIMBA_REPO_PROFILES_DIR"] = str(cfg.profiles_dir)
        srv = OwnerGateHttpTriggerServer(
            cfg,
            dispatch_fn=_build_cli_dispatch_fn(cfg, eval_cmd=args.eval_cmd, session_db=args.session_db, profiles=profiles, guard=guard, env=eff_env),
            profiles=profiles if cfg.multi_repo_mode else None,
            env=eff_env,
        )
        srv.start()
        emit_aimba_health_v1("ready")
        try:
            while not guard.is_cancelled():
                time.sleep(0.2)
        finally:
            srv.stop(deadline_monotonic=time.monotonic() + guard.remaining_cleanup_budget())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
