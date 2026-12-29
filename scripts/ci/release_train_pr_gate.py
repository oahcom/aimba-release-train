#!/usr/bin/env python3
"""Fail-closed GitHub PR evidence and Actions OIDC provenance gate (stdlib only)."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any
from pathlib import Path

_CI = str(Path(__file__).resolve().parent)
if _CI not in sys.path:
    sys.path.insert(0, _CI)
import release_train_evidence as evidence

_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_JWT = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_UUID = evidence.UUID_SESSION_RE
_WORKER = evidence.NON_CHATGPT_WORKER_RE
_FIELDS = {
    "head_sha", "worker_session", "reviewer_1", "reviewer_2", "verdict",
    "reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256",
    "reviewer_1_reply", "reviewer_2_reply",
}
_MAX_RESPONSE = 2 * 1024 * 1024
_MAX_PAGES = 20
_ENDPOINT = "/v1/provenance/verify"


class GateError(Exception):
    """A safe, single-line diagnostic code; never embeds remote or credential data."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        return None


_OPENER = urllib.request.build_opener(NoRedirect)


def _url(value: str, allow_local: bool) -> urllib.parse.SplitResult:
    try:
        parsed = urllib.parse.urlsplit(value)
        host = (parsed.hostname or "").lower()
        local = host in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme not in ({"https", "http"} if allow_local else {"https"}):
            raise GateError("URL_SCHEME_REJECTED")
        if not host or parsed.username is not None or parsed.password is not None or parsed.fragment:
            raise GateError("URL_INVALID")
        if parsed.scheme == "http" and not (allow_local and local):
            raise GateError("INSECURE_HOST_REJECTED")
        return parsed
    except ValueError:
        raise GateError("URL_INVALID") from None


def _read_response(response: Any) -> bytes:
    data = response.read(_MAX_RESPONSE + 1)
    if len(data) > _MAX_RESPONSE:
        raise GateError("RESPONSE_TOO_LARGE")
    return data


def _request(url: str, method: str, headers: dict[str, str], body: bytes | None,
             timeout: int) -> tuple[int, Any, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as response:
            return response.status, response.headers, _read_response(response)
    except urllib.error.HTTPError as exc:
        with exc:
            if 300 <= exc.code < 400:
                raise GateError("REDIRECT_REJECTED") from None
            try:
                return exc.code, exc.headers, _read_response(exc)
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError):
                raise GateError("HTTP_REQUEST_FAILED") from None
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError):
        raise GateError("HTTP_REQUEST_FAILED") from None


def _json(data: bytes) -> Any:
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise GateError("JSON_INVALID") from None


def _comments(repo: str, number: int, api_url: str, token: str,
              timeout: int, allow_local: bool) -> list[str]:
    owner, name = repo.split("/", 1)
    suffix = f"/repos/{owner}/{name}/issues/{number}/comments"
    base = api_url.rstrip("/") + f"{suffix}?per_page=100"
    expected = urllib.parse.urlsplit(base)
    api_prefix = expected.path[:-len(suffix)]
    repo_id_re = re.compile(rf"^{re.escape(api_prefix)}/repositories/([0-9]+)/issues/{number}/comments$")
    pinned_repo_id: str | None = None
    next_url: str | None = base
    bodies: list[str] = []
    seen: set[str] = set()
    total = 0
    for _ in range(_MAX_PAGES):
        if not next_url or next_url in seen:
            break
        seen.add(next_url)
        parsed = _url(next_url, allow_local)
        if (parsed.scheme, parsed.netloc) != (expected.scheme, expected.netloc):
            raise GateError("PAGINATION_ORIGIN_REJECTED")
        if parsed.path != expected.path:
            repo_match = repo_id_re.fullmatch(parsed.path)
            if not repo_match:
                raise GateError("PAGINATION_ORIGIN_REJECTED")
            repo_id = repo_match.group(1)
            if pinned_repo_id is None:
                pinned_repo_id = repo_id
            elif repo_id != pinned_repo_id:
                raise GateError("PAGINATION_ORIGIN_REJECTED")
        status, headers, raw = _request(next_url, "GET", {
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }, None, timeout)
        if status != 200:
            raise GateError("GITHUB_COMMENTS_HTTP_ERROR")
        items = _json(raw)
        if not isinstance(items, list):
            raise GateError("GITHUB_COMMENTS_INVALID")
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("body"), str):
                raise GateError("GITHUB_COMMENT_INVALID")
            bodies.append(item["body"])
        total += len(raw)
        if total > _MAX_PAGES * _MAX_RESPONSE:
            raise GateError("COMMENTS_TOO_LARGE")
        link = headers.get("Link", "")
        next_url = None
        for part in link.split(","):
            match = re.match(r'\s*<([^>]+)>\s*;\s*rel="next"', part)
            if match:
                next_url = urllib.parse.urljoin(base, match.group(1))
                break
    if next_url:
        raise GateError("PAGINATION_LIMIT")
    return bodies


def _validate_optional_evidence_fields(obj: dict[str, Any], head_sha: str) -> tuple[str, str, str]:
    del head_sha
    if "schema_version" in obj:
        sv = obj["schema_version"]
        if isinstance(sv, bool) or not isinstance(sv, int) or not (
            evidence.EVIDENCE_SCHEMA_V2 <= sv <= evidence.LATEST_EVIDENCE_SCHEMA_VERSION
        ):
            raise GateError("EVIDENCE_FIELDS_INVALID")
    if any(
        k in obj and obj[k] is None for k in ("review_provider", "reviewer_1_provider", "reviewer_2_provider")
    ):
        raise GateError("EVIDENCE_FIELDS_INVALID")
    norm_provider, prov1, prov2, _ = evidence.resolve_reviewer_providers(
        obj.get("review_provider") if "review_provider" in obj else None,
        obj.get("reviewer_1_provider") if "reviewer_1_provider" in obj else None,
        obj.get("reviewer_2_provider") if "reviewer_2_provider" in obj else None,
    )
    if norm_provider is None or prov1 is None or prov2 is None:
        raise GateError("EVIDENCE_FIELDS_INVALID")
    return norm_provider, prov1, prov2


def _validate_reviewer_id(sid: str, provider: str) -> None:
    pattern = evidence.GEMINI_REVIEWER_RE if evidence.is_gemini_review_provider(provider) else _UUID
    if not pattern.fullmatch(sid):
        raise GateError("REVIEWER_ID_INVALID")


def _validate_evidence_sessions_and_digests(obj: dict[str, Any], prov1: str, prov2: str) -> tuple[str, str, str]:
    worker, reviewer1, reviewer2 = (
        obj[k].strip().lower() for k in ("worker_session", "reviewer_1", "reviewer_2")
    )
    if not (_UUID.fullmatch(worker) or _WORKER.fullmatch(worker)):
        raise GateError("WORKER_ID_INVALID")
    _validate_reviewer_id(reviewer1, prov1)
    _validate_reviewer_id(reviewer2, prov2)
    if len({worker, reviewer1, reviewer2}) != 3:
        raise GateError("SESSION_ISOLATION_VIOLATION")
    for key in (
        "reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256",
    ):
        if not _SHA256.fullmatch(obj[key]):
            raise GateError("EVIDENCE_DIGEST_INVALID")
    return worker, reviewer1, reviewer2


def _attach_provider_fields(
    payload: dict[str, str | int | list[str]], norm_provider: str, prov1: str, prov2: str,
) -> None:
    if evidence.is_gemini_review_provider(prov1) or evidence.is_gemini_review_provider(prov2):
        payload["review_provider"] = norm_provider
        payload["reviewer_1_provider"] = prov1
        payload["reviewer_2_provider"] = prov2


def _attach_combine_commits(obj: dict[str, Any], payload: dict[str, str | int | list[str]]) -> None:
    raw_comb = obj.get("combine_with_commits")
    if isinstance(raw_comb, list) and raw_comb:
        payload["combine_with_commits"] = [str(x).strip().lower() for x in raw_comb if str(x or "").strip()]


def _extract_evidence(comments: list[str], head_sha: str,
                      number: int) -> dict[str, str | int]:
    matching: list[dict[str, Any]] = []
    first_error: str | None = None
    for body in comments:
        for match in evidence.REVIEW_EVIDENCE_RE.finditer(body):
            try:
                obj = json.loads(match.group(1))
            except json.JSONDecodeError:
                first_error = first_error or "EVIDENCE_JSON_INVALID"
                continue
            if not isinstance(obj, dict):
                first_error = first_error or "EVIDENCE_FIELDS_INVALID"
                continue
            raw_sha = obj.get("head_sha")
            if isinstance(raw_sha, str) and _SHA40.fullmatch(raw_sha):
                if raw_sha != head_sha:
                    continue
                matching.append(obj)
            elif "head_sha" not in obj:
                first_error = first_error or "EVIDENCE_FIELDS_INVALID"
            elif not isinstance(raw_sha, str):
                first_error = first_error or "EVIDENCE_TYPES_INVALID"
            else:
                first_error = first_error or "EVIDENCE_SHA_INVALID"
    if len(matching) > 1:
        raise GateError("EVIDENCE_MISSING_OR_AMBIGUOUS")
    if not matching:
        raise GateError(first_error or "EVIDENCE_MISSING")
    obj = matching[0]
    _optional = {
        "supersedes_commits", "combine_with_commits", "schema_version", "pr_body_sha256", "verified_pr_body_sha256",
        "reviewer_1_reply_sha256", "reviewer_2_reply_sha256",
        "review_provider", "reviewer_1_provider", "reviewer_2_provider",
    }
    if not _FIELDS.issubset(obj) or not set(obj).issubset(_FIELDS | _optional):
        raise GateError("EVIDENCE_FIELDS_INVALID")
    if any(not isinstance(obj.get(k), str) for k in _FIELDS):
        raise GateError("EVIDENCE_TYPES_INVALID")
    norm_provider, prov1, prov2 = _validate_optional_evidence_fields(obj, head_sha)
    if obj["verdict"].upper() != "APPROVE_2X":
        raise GateError("EVIDENCE_VERDICT_INVALID")
    worker, reviewer1, reviewer2 = _validate_evidence_sessions_and_digests(obj, prov1, prov2)
    payload: dict[str, str | int | list[str]] = {
        "head_ref_oid": head_sha,
        "worker_session": worker,
        "reviewer_1": reviewer1,
        "reviewer_2": reviewer2,
        "reviewer_1_prompt_sha256": obj["reviewer_1_prompt_sha256"],
        "reviewer_2_prompt_sha256": obj["reviewer_2_prompt_sha256"],
        "pr_number": number,
    }
    _attach_provider_fields(payload, norm_provider, prov1, prov2)
    for key in ("reviewer_1_reply_sha256", "reviewer_2_reply_sha256"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            payload[key] = val.strip()
    raw_sup = obj.get("supersedes_commits")
    if isinstance(raw_sup, list) and raw_sup:
        payload["supersedes_commits"] = [str(x).strip().lower() for x in raw_sup if str(x or "").strip()]
    _attach_combine_commits(obj, payload)
    body_sha = str(obj.get("verified_pr_body_sha256") or obj.get("pr_body_sha256") or "").strip().lower()
    if body_sha:
        if not re.fullmatch(r"[0-9a-f]{64}", body_sha):
            raise GateError("EVIDENCE_PR_BODY_SHA256_INVALID")
        payload["pr_body_sha256"] = body_sha
    return payload


def _oidc_token(audience: str, request_url: str, request_token: str,
                timeout: int, allow_local: bool) -> str:
    parsed = _url(request_url, allow_local)
    query = [(k, v) for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
             if k != "audience"]
    query.append(("audience", audience))
    url = urllib.parse.urlunsplit(parsed._replace(query=urllib.parse.urlencode(query)))
    status, _, raw = _request(url, "GET", {
        "Authorization": "Bearer " + request_token,
        "Accept": "application/json",
    }, None, timeout)
    if status != 200:
        raise GateError("OIDC_TOKEN_HTTP_ERROR")
    value = _json(raw)
    jwt = value.get("value") if isinstance(value, dict) else None
    if not isinstance(jwt, str) or len(jwt) > 16384 or not _JWT.fullmatch(jwt):
        raise GateError("OIDC_TOKEN_INVALID")
    return jwt


def _verifier_url(value: str, allow_local: bool) -> str:
    parsed = _url(value, allow_local)
    if parsed.query:
        raise GateError("VERIFIER_URL_INVALID")
    path = parsed.path.rstrip("/")
    if path.endswith(_ENDPOINT):
        final_path = path
    else:
        final_path = path + _ENDPOINT
    return urllib.parse.urlunsplit(parsed._replace(path=final_path))


def verify(args: argparse.Namespace) -> None:
    if not _SHA40.fullmatch(args.head_sha):
        raise GateError("HEAD_SHA_INVALID")
    if args.timeout < 1 or args.timeout > 60:
        raise GateError("TIMEOUT_INVALID")
    if not args.oidc_audience or len(args.oidc_audience) > 256:
        raise GateError("OIDC_AUDIENCE_INVALID")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
        raise GateError("REPOSITORY_INVALID")
    owner, name = args.repo.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise GateError("REPOSITORY_INVALID")
    github_token = os.environ.get("GITHUB_TOKEN", "")
    oidc_url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    oidc_request_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    if not github_token:
        raise GateError("GITHUB_TOKEN_MISSING")
    if not oidc_url or not oidc_request_token:
        raise GateError("OIDC_ENV_MISSING")
    raw_github_sha = str(getattr(args, "github_sha", None) or os.environ.get("GITHUB_SHA") or "").strip().lower()
    if raw_github_sha and not _SHA40.fullmatch(raw_github_sha):
        raise GateError("GITHUB_SHA_INVALID")
    _url(args.github_api_url, args.allow_insecure_localhost)
    verifier_url = _verifier_url(args.verifier_url, args.allow_insecure_localhost)
    comments = _comments(args.repo, args.pr_number, args.github_api_url,
                         github_token, args.timeout, args.allow_insecure_localhost)
    payload = _extract_evidence(comments, args.head_sha, args.pr_number)
    payload["repo"] = args.repo
    if raw_github_sha:
        payload["github_sha"] = raw_github_sha
    jwt = _oidc_token(args.oidc_audience, oidc_url, oidc_request_token,
                      args.timeout, args.allow_insecure_localhost)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    status, _, raw = _request(verifier_url, "POST", {
        "Authorization": "Bearer " + jwt,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }, body, args.timeout)
    if status != 200:
        raise GateError("VERIFIER_HTTP_ERROR")
    result = _json(raw)
    if (not isinstance(result, dict) or set(result) != {"verified", "error_code"}
            or result.get("verified") is not True or result.get("error_code") is not None):
        raise GateError("PROVENANCE_NOT_VERIFIED")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr-number", type=int, required=True)
    parser.add_argument("--head-sha", required=True)
    parser.add_argument("--github-sha", default="")
    parser.add_argument("--verifier-url", required=True)
    parser.add_argument("--oidc-audience", required=True)
    parser.add_argument("--github-api-url", default="https://api.github.com")
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--allow-insecure-localhost", action="store_true")
    args = parser.parse_args(argv)
    if args.pr_number <= 0:
        print("ERROR: PR_NUMBER_INVALID", file=sys.stderr)
        return 2
    try:
        verify(args)
    except GateError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception:
        print("ERROR: GATE_FAILED", file=sys.stderr)
        return 1
    print("PR evidence and OIDC provenance verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
