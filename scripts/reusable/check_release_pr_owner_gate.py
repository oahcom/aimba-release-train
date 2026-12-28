#!/usr/bin/env python3
"""Fail-closed multi-repo Owner review gate and Actions OIDC trigger."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

try:
    from markdown_strip import parse_iso_calendar_date, strip_markdown_blocks
    from release_diff_fingerprint import (
        compute_pr_diff_fingerprint,
        is_git_ancestor,
        normalize_diff_fingerprint,
        pr_diff_fingerprint_matches,
    )
except ModuleNotFoundError:
    from scripts.reusable.markdown_strip import parse_iso_calendar_date, strip_markdown_blocks
    from scripts.reusable.release_diff_fingerprint import (
        compute_pr_diff_fingerprint,
        is_git_ancestor,
        normalize_diff_fingerprint,
        pr_diff_fingerprint_matches,
    )

DEFAULT_API_URL = "https://api.github.com"
TIMEOUT_SECONDS = 20
MAX_COMMENT_PAGES = 50
MAX_GITHUB_API_BYTES = 10 * 1024 * 1024
MAX_OWNER_RUNS = 2
TRUSTED_LOGINS_ENV = "AIMBA_OWNER_GATE_TRUSTED_LOGINS"
DIFF_FP_ENV = "AIMBA_OWNER_GATE_DIFF_FP"
GIT_REPO_ROOT_ENV = "AIMBA_GIT_REPO_ROOT"
BASE_REF_ENV = "AIMBA_BASE_REF"
SIGNING_PUBKEY_ENV = "AIMBA_OWNER_GATE_SIGNING_PUBKEY"
REQUIRE_SIG_ENV = "AIMBA_OWNER_GATE_REQUIRE_SIG"
TRIGGER_URL_ENV = "AIMBA_OWNER_GATE_TRIGGER_URL"
TRIGGER_AUDIENCE_ENV = "AIMBA_OWNER_GATE_OIDC_AUDIENCE"
ALLOWED_TRIGGER_HOSTS_ENV = "AIMBA_OWNER_GATE_ALLOWED_TRIGGER_HOSTS"
ALLOWED_TRIGGER_PATHS_ENV = "AIMBA_OWNER_GATE_ALLOWED_TRIGGER_PATHS"
DEFAULT_ALLOWED_TRIGGER_HOSTS = frozenset({"so-mcp.oachom0831.xyz"})
DEFAULT_ALLOWED_TRIGGER_PATHS = frozenset({"/v1/owner-gate/trigger"})
MAX_OIDC_RESPONSE_BYTES = 65536
TARGET_BRANCH_PATTERN_ENV = "AIMBA_TARGET_BRANCH_PATTERN"
DEFAULT_TARGET_BRANCH_PATTERN = r"^release/"
DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
_RECEIPT_SIG_DOMAIN = "aimba-owner-gate-receipt-v1"
_SIG_HEX_RE = re.compile(r"^[0-9a-f]{128}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SYNC_BRANCH_RE = re.compile(r"^sync/main-to-release-(\d{4}-\d{2}-\d{2})$")
_NO_AUTO_TRIGGER_STATUSES = frozenset({"changes_requested", "rejected", "owner_reject", "owner_rejected"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
RECEIPT_LINE_RE = re.compile(
    r"^[ \t]*<!--\s*aimba-owner-gate:\s*"
    r"run=(?P<run>[12])/2\s+"
    r"head=(?P<head>[0-9a-fA-F]{40})"
    r"(?:\s+fp=(?P<fp_before>[0-9a-fA-F]{16,64}))?"
    r"\s+status=(?P<status>passed|changes_requested|auto_bypassed|rejected|owner_reject|owner_rejected)"
    r"(?:\s+fp=(?P<fp_after>[0-9a-fA-F]{16,64}))?"
    r"(?:\s+sig=(?P<sig>[0-9a-fA-F]{128}))?"
    r"\s*-->[ \t]*$"
)


class GateError(Exception):
    """Fail-closed metadata or GitHub API error."""


@dataclass(frozen=True)
class OwnerReceipt:
    run: int
    head: str
    status: str
    fp: str | None = None
    sig: str | None = None


def resolve_target_branch_pattern(raw: str | None = None) -> re.Pattern[str]:
    pat = (os.environ.get(TARGET_BRANCH_PATTERN_ENV, DEFAULT_TARGET_BRANCH_PATTERN) if raw is None else raw).strip()
    if not pat or len(pat) > 256:
        raise GateError(f"Invalid {TARGET_BRANCH_PATTERN_ENV}: {pat!r}")
    try:
        return re.compile(pat)
    except re.error as exc:
        raise GateError(f"Invalid regex in {TARGET_BRANCH_PATTERN_ENV}: {exc}") from exc


def _req_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise GateError(f"Invalid {field}")
    return value


def parse_event(path: str) -> dict[str, Any]:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise GateError(f"Cannot read event JSON {path!r}: {exc}") from exc
    pr = raw.get("pull_request") if isinstance(raw, dict) else None
    if not isinstance(pr, dict):
        raise GateError("Missing pull_request object in event payload")
    number = pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise GateError("Invalid pull_request.number")
    base, head = pr.get("base"), pr.get("head")
    if not isinstance(base, dict) or not isinstance(head, dict):
        raise GateError("Missing pull_request.base or pull_request.head")
    base_ref = _req_str(base.get("ref"), "pull_request.base.ref")
    raw_base_sha = base.get("sha")
    base_sha = raw_base_sha.strip().lower() if isinstance(raw_base_sha, str) and SHA_RE.fullmatch(raw_base_sha.strip()) else None
    head_ref = _req_str(head.get("ref"), "pull_request.head.ref")
    head_sha = _req_str(head.get("sha"), "pull_request.head.sha")
    if not SHA_RE.fullmatch(head_sha):
        raise GateError(f"Invalid pull_request.head.sha: {head_sha!r}")
    base_repo = _req_str((base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), dict) else None, "pull_request.base.repo.full_name")
    head_repo = _req_str((head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), dict) else None, "pull_request.head.repo.full_name")
    user = pr.get("user")
    author = _req_str(user.get("login") if isinstance(user, dict) else None, "pull_request.user.login").lower()
    draft = pr.get("draft", False)
    if not isinstance(draft, bool):
        raise GateError("Invalid pull_request.draft")
    return {
        "number": number, "base_ref": base_ref, "base_sha": base_sha, "head_ref": head_ref,
        "head_sha": head_sha.lower(), "repo": base_repo, "author": author,
        "is_same_repo": head_repo.casefold() == base_repo.casefold(), "draft": draft,
    }


def trusted_logins_from_env() -> frozenset[str]:
    extra = os.environ.get(TRUSTED_LOGINS_ENV, "")
    return DEFAULT_TRUSTED_LOGINS | {s.strip().lower() for s in extra.split(",") if s.strip()}


def normalize_public_key_pem(raw_pubkey: str) -> bytes:
    cleaned = (raw_pubkey or "").strip()
    if not cleaned:
        raise GateError("Empty Ed25519 signing public key")
    if "BEGIN PUBLIC KEY" in cleaned:
        return (cleaned + "\n").encode("utf-8")
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise GateError("Invalid AIMBA_OWNER_GATE_SIGNING_PUBKEY format") from exc
    if b"BEGIN PUBLIC KEY" in decoded:
        return decoded
    raise GateError("Unsupported AIMBA_OWNER_GATE_SIGNING_PUBKEY encoding")


def signing_policy_from_env() -> tuple[bytes | None, bool]:
    require_sig = (os.environ.get(REQUIRE_SIG_ENV) or "").strip().lower() in _TRUTHY
    raw_pub = (os.environ.get(SIGNING_PUBKEY_ENV) or "").strip()
    if not raw_pub:
        if require_sig:
            raise GateError(f"{REQUIRE_SIG_ENV}=1 requires {SIGNING_PUBKEY_ENV} to be configured")
        return None, False
    return normalize_public_key_pem(raw_pub), True


def canonical_receipt_payload(event: dict[str, Any], receipt: OwnerReceipt) -> bytes:
    norm_repo = str(event["repo"]).strip().lower()
    lines = (
        _RECEIPT_SIG_DOMAIN,
        f"repo={norm_repo}",
        f"pr={int(event['number'])}",
        f"run={receipt.run}/2",
        f"head={receipt.head.strip().lower()}",
        f"status={receipt.status.strip().lower()}",
        f"fp={(receipt.fp or '').strip().lower()}",
    )
    return "\n".join(lines).encode("utf-8")


def _verify_sig_openssl(payload: bytes, sig_bytes: bytes, public_key_pem: bytes) -> bool:
    with tempfile.TemporaryDirectory(prefix="aimba_verify_") as tmp:
        pub_file, msg_file, sig_file = Path(tmp) / "pub.pem", Path(tmp) / "msg.bin", Path(tmp) / "sig.bin"
        pub_file.write_bytes(public_key_pem)
        msg_file.write_bytes(payload)
        sig_file.write_bytes(sig_bytes)
        try:
            proc = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_file), "-rawin", "-in", str(msg_file), "-sigfile", str(sig_file)],
                capture_output=True, timeout=10, check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0


def verify_receipt_signature(event: dict[str, Any], receipt: OwnerReceipt, public_key_pem: bytes) -> bool:
    sig_hex = (receipt.sig or "").strip().lower()
    if not _SIG_HEX_RE.fullmatch(sig_hex):
        return False
    sig_bytes = bytes.fromhex(sig_hex)
    payload = canonical_receipt_payload(event, receipt)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        key = load_pem_public_key(public_key_pem)
        if not isinstance(key, Ed25519PublicKey):
            return False
        try:
            key.verify(sig_bytes, payload)
            return True
        except InvalidSignature:
            return False
    except ImportError:
        return _verify_sig_openssl(payload, sig_bytes, public_key_pem)
    except Exception:
        return False


def is_valid_sync_branch(ref: str) -> bool:
    match = SYNC_BRANCH_RE.fullmatch(ref)
    return bool(match and parse_iso_calendar_date(match.group(1)) is not None)


def is_trusted_comment(comment: Any, trusted_logins: frozenset[str]) -> bool:
    user = comment.get("user") if isinstance(comment, dict) else None
    login = user.get("login") if isinstance(user, dict) else None
    return isinstance(login, str) and login.strip().lower() in trusted_logins


def _parse_receipt_match(match: re.Match[str]) -> OwnerReceipt | None:
    fp_before, fp_after = match.group("fp_before"), match.group("fp_after")
    if fp_before and fp_after:
        return None
    fp_val = (fp_before or fp_after).lower() if (fp_before or fp_after) else None
    sig_val = match.group("sig").lower() if match.group("sig") else None
    return OwnerReceipt(int(match.group("run")), match.group("head").lower(), match.group("status"), fp=fp_val, sig=sig_val)


def extract_trusted_receipts(
    comments: list[dict[str, Any]], trusted_logins: frozenset[str] | None = None, *,
    event: dict[str, Any] | None = None, signing_pubkey_pem: bytes | None = None, require_signature: bool = False,
) -> list[OwnerReceipt]:
    logins = DEFAULT_TRUSTED_LOGINS if trusted_logins is None else trusted_logins
    enforce_sig = require_signature or signing_pubkey_pem is not None
    if enforce_sig and (signing_pubkey_pem is None or event is None):
        raise GateError("Signature verification requested without public key or event context")
    receipts: list[OwnerReceipt] = []
    for comment in comments:
        if not is_trusted_comment(comment, logins) or not isinstance(comment.get("body"), str):
            continue
        for line in strip_markdown_blocks(comment["body"]):
            match = RECEIPT_LINE_RE.fullmatch(line)
            receipt = _parse_receipt_match(match) if match else None
            if receipt is None:
                continue
            if enforce_sig:
                assert signing_pubkey_pem is not None and event is not None
                if not verify_receipt_signature(event, receipt, signing_pubkey_pem):
                    continue
            receipts.append(receipt)
    return receipts


def _github_headers(token: str) -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json", "Authorization": f"Bearer {token.strip()}",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "aimba-release-owner-gate",
    }


def _read_github_json(
    req: urllib.request.Request, opener: Callable[..., Any] | None, max_bytes: int = MAX_GITHUB_API_BYTES,
) -> tuple[Any, str]:
    active_opener = _open_no_redirect if opener is None else opener
    with active_opener(req, timeout=TIMEOUT_SECONDS) as resp:
        geturl = getattr(resp, "geturl", None)
        if callable(geturl):
            final_url = geturl()
            if final_url and final_url != req.full_url:
                raise GateError("GitHub API redirect refused")
        raw = resp.read(max_bytes + 1)
        link_header = (getattr(resp, "headers", None) or {}).get("Link", "")
    if len(raw) > max_bytes:
        raise GateError(f"GitHub API response exceeded {max_bytes} bytes")
    return json.loads(raw.decode("utf-8")), link_header


def fetch_pr_comments(
    repo: str, pr_number: int, token: str, api_url: str = DEFAULT_API_URL,
    opener: Callable[..., Any] | None = None,
) -> list[dict[str, Any]]:
    if not token or not token.strip():
        raise GateError("GITHUB_TOKEN is required to read PR comments")
    all_comments: list[dict[str, Any]] = []
    base = api_url.rstrip("/")
    for page in range(1, MAX_COMMENT_PAGES + 1):
        req = urllib.request.Request(f"{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100&page={page}", headers=_github_headers(token), method="GET")
        try:
            data, _ = _read_github_json(req, opener)
        except GateError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise GateError(f"Failed to fetch PR comments (page {page}): {exc}") from exc
        if not isinstance(data, list):
            raise GateError(f"Unexpected GitHub API comments response on page {page}")
        all_comments.extend(data)
        if len(data) < 100:
            return all_comments
    raise GateError(f"PR comment pagination exceeded {MAX_COMMENT_PAGES} pages")


def fetch_pr_commits(
    repo: str, pr_number: int, token: str, api_url: str = DEFAULT_API_URL,
    opener: Callable[..., Any] | None = None,
) -> list[dict[str, Any]] | None:
    if not token or not token.strip():
        raise GateError("GITHUB_TOKEN is required to verify sync PR commits")
    req = urllib.request.Request(f"{api_url.rstrip('/')}/repos/{repo}/pulls/{pr_number}/commits?per_page=100", headers=_github_headers(token), method="GET")
    try:
        data, link_header = _read_github_json(req, opener)
    except GateError:
        raise
    except (urllib.error.URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise GateError(f"Failed to fetch PR commits: {exc}") from exc
    if not isinstance(data, list):
        raise GateError("Unexpected GitHub API commits response")
    return None if (not data or len(data) >= 100 or 'rel="next"' in link_header) else data


def all_commits_trusted(commits: list[dict[str, Any]] | None, trusted_logins: frozenset[str]) -> bool:
    if not commits:
        return False
    for commit in commits:
        author_login = (commit.get("author") or {}).get("login") if isinstance(commit, dict) and isinstance(commit.get("author"), dict) else None
        committer_login = (commit.get("committer") or {}).get("login") if isinstance(commit, dict) and isinstance(commit.get("committer"), dict) else None
        if not isinstance(author_login, str) or author_login.strip().lower() not in trusted_logins:
            return False
        if not isinstance(committer_login, str):
            return False
        nc = committer_login.strip().lower()
        if nc != "web-flow" and nc not in trusted_logins:
            return False
    return True


def check_skip(
    event: dict[str, Any], trusted_logins: frozenset[str] | None = None, *,
    commits_loader: Callable[[], list[dict[str, Any]] | None] | None = None,
    target_branch_pattern: re.Pattern[str] | None = None,
) -> tuple[int, str] | None:
    logins = DEFAULT_TRUSTED_LOGINS if trusted_logins is None else trusted_logins
    pattern = target_branch_pattern if target_branch_pattern is not None else re.compile(DEFAULT_TARGET_BRANCH_PATTERN)
    if not pattern.search(event["base_ref"]):
        return 0, f"Skipped: base_ref {event['base_ref']!r} does not match target branch pattern."
    if event["draft"]:
        return 0, f"Skipped: PR #{event['number']} is a draft."
    if event["is_same_repo"] and is_valid_sync_branch(event["head_ref"]) and event["author"] in logins:
        commits = commits_loader() if commits_loader is not None else None
        if all_commits_trusted(commits, logins):
            return 0, f"Skipped: trusted same-repo sync PR ({event['head_ref']} -> {event['base_ref']})."
    return None


def _normalize_fp(value: Any) -> str | None:
    return (normalize_diff_fingerprint(value) or None) if isinstance(value, str) else None


def _evaluate_passed_receipt(
    pr_num: int, pr_head: str, latest: OwnerReceipt, explicit_fp: str | None,
    event: dict[str, Any], repo_root: Path | str | None, base_ref: str | None,
) -> tuple[int, str]:
    if latest.head == pr_head:
        return 0, f"PASSED: PR #{pr_num} Owner gate satisfied (run={latest.run}/{MAX_OWNER_RUNS}, head={latest.head[:12]})."
    receipt_fp = _normalize_fp(latest.fp)
    eff_base_ref = (base_ref or "").strip() or event.get("base_sha") or f"origin/{event['base_ref']}"
    ancestor_ok = is_git_ancestor(repo_root, latest.head, pr_head)
    current_fp = explicit_fp if (explicit_fp is not None or not ancestor_ok or receipt_fp is None) else compute_pr_diff_fingerprint(repo_root, eff_base_ref, pr_head)
    if ancestor_ok and receipt_fp is not None and pr_diff_fingerprint_matches(receipt_fp, current_fp):
        assert current_fp is not None
        return 0, f"PASSED: PR #{pr_num} satisfied via matching diff fingerprint ({latest.head[:12]} -> {pr_head[:12]}, fp={current_fp[:12]})."
    return 1, f"BLOCKED: PR #{pr_num} latest passed receipt is stale (receipt={latest.head[:12]}, head={pr_head[:12]})."


def evaluate_receipts(
    event: dict[str, Any], receipts: list[OwnerReceipt], diff_fingerprint: str | None = None, *,
    repo_root: Path | str | None = None, base_ref: str | None = None,
) -> tuple[int, str]:
    pr_num, pr_head = event["number"], event["head_sha"].lower()
    explicit_fp = _normalize_fp(diff_fingerprint if diff_fingerprint is not None else event.get("diff_fingerprint"))
    if not receipts:
        return 1, f"BLOCKED: PR #{pr_num} has 0/{MAX_OWNER_RUNS} trusted Owner gate receipts."
    latest = receipts[-1]
    run_count = max((r.run for r in receipts), default=0)
    if latest.status == "auto_bypassed":
        if latest.head == pr_head:
            return 0, f"PASSED: PR #{pr_num} auto_bypassed receipt matches HEAD {pr_head[:12]}."
        return 1, f"BLOCKED: PR #{pr_num} auto_bypassed receipt is stale ({latest.head[:12]} != {pr_head[:12]})."
    if latest.status == "passed":
        return _evaluate_passed_receipt(pr_num, pr_head, latest, explicit_fp, event, repo_root, base_ref)
    return 1, f"BLOCKED: PR #{pr_num} Owner review returned {latest.status} (run={run_count}/{MAX_OWNER_RUNS}, head={latest.head[:12]})."


def should_trigger_owner_review(receipts: list[OwnerReceipt], gate_code: int) -> tuple[bool, str]:
    if gate_code == 0:
        return False, "gate_passed"
    if not receipts:
        return True, "missing_receipt"
    latest_status = receipts[-1].status.strip().lower()
    return (False, f"awaiting_human_action:{latest_status}") if latest_status in _NO_AUTO_TRIGGER_STATUSES else (True, f"stale_{latest_status}")


def _build_trigger_payload(event: dict[str, Any], github_sha: str | None) -> tuple[dict[str, Any] | None, str | None]:
    raw_sha = str(github_sha if github_sha is not None else os.environ.get("GITHUB_SHA") or "").strip().lower()
    if not _HEX40_RE.fullmatch(raw_sha):
        return None, "github_sha_invalid"
    return {
        "repo": event["repo"],
        "pr_number": event["number"],
        "head_sha": event["head_sha"],
        "github_sha": raw_sha,
    }, None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _open_no_redirect(req: urllib.request.Request, timeout: int = 8) -> Any:
    return urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _parse_allowlist_env(env_name: str, defaults: frozenset[str], *, is_path: bool = False) -> frozenset[str] | None:
    if env_name not in os.environ:
        return defaults
    raw = os.environ[env_name]
    items = [item.strip() for item in raw.split(",")]
    if not items or any(not item or "*" in item or any(c.isspace() for c in item) for item in items):
        return None
    if is_path:
        if any(not item.startswith("/") or "?" in item or "#" in item or ".." in item.split("/") for item in items):
            return None
        return frozenset(items)
    normed = {item.lower() for item in items}
    if any("/" in item or ":" in item or _is_ip_literal(item) for item in normed):
        return None
    return frozenset(normed)


def _validate_trigger_url(raw_url: str, allowed_hosts: frozenset[str], allowed_paths: frozenset[str]) -> str | None:
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.scheme != "https":
        return "trigger_url_not_https"
    if parsed.username is not None or parsed.password is not None:
        return "trigger_url_userinfo_forbidden"
    if parsed.query or parsed.fragment:
        return "trigger_url_query_or_fragment_forbidden"
    try:
        port = parsed.port
    except ValueError:
        return "trigger_url_invalid_port"
    if port not in (None, 443):
        return "trigger_url_port_forbidden"
    host = (parsed.hostname or "").lower()
    if not host or _is_ip_literal(host) or host not in allowed_hosts:
        return "trigger_url_host_forbidden"
    if parsed.path not in allowed_paths:
        return "trigger_url_path_forbidden"
    return None


def _validate_oidc_url(raw_url: str) -> str | None:
    parsed = urllib.parse.urlsplit(raw_url)
    if parsed.scheme != "https":
        return "oidc_url_not_https"
    if parsed.username is not None or parsed.password is not None or parsed.fragment or not parsed.hostname:
        return "oidc_url_invalid"
    try:
        if parsed.port not in (None, 443):
            return "oidc_url_port_forbidden"
    except ValueError:
        return "oidc_url_invalid"
    host = parsed.hostname.lower()
    if _is_ip_literal(host) or not (
        host == "token.actions.githubusercontent.com" or host.endswith(".actions.githubusercontent.com")
    ):
        return "oidc_url_host_forbidden"
    return None


def _validate_audience(audience: str, allowed_hosts: frozenset[str], allowed_paths: frozenset[str] | None = None) -> str | None:
    if not audience:
        return "oidc_audience_unset"
    parsed = urllib.parse.urlsplit(audience)
    if parsed.scheme != "https" or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        return "oidc_audience_invalid"
    try:
        if parsed.port not in (None, 443):
            return "oidc_audience_invalid"
    except ValueError:
        return "oidc_audience_invalid"
    host = (parsed.hostname or "").lower()
    if not host or _is_ip_literal(host) or host not in allowed_hosts:
        return "oidc_audience_host_forbidden"
    if allowed_paths is not None and parsed.path not in allowed_paths:
        return "oidc_audience_path_forbidden"
    return None


def _fetch_oidc_jwt(token_url: str, oidc_req_token: str, active_opener: Callable[..., Any]) -> tuple[str | None, str | None]:
    token_req = urllib.request.Request(
        token_url,
        headers={"Authorization": f"Bearer {oidc_req_token}", "Accept": "application/json"},
        method="GET",
    )
    with active_opener(token_req, timeout=8) as resp:
        geturl = getattr(resp, "geturl", None)
        if callable(geturl) and geturl() != token_url:
            return None, "oidc_redirect_refused"
        raw = resp.read(MAX_OIDC_RESPONSE_BYTES + 1)
    if len(raw) > MAX_OIDC_RESPONSE_BYTES:
        return None, "oidc_response_too_large"
    jwt_token = str(json.loads(raw.decode("utf-8")).get("value") or "").strip()
    return (jwt_token, None) if jwt_token else (None, "oidc_token_empty")


def trigger_owner_gate_if_configured(
    event: dict[str, Any], *, opener: Callable[..., Any] | None = None, github_sha: str | None = None,
) -> tuple[bool, str]:
    """Send GitHub Actions OIDC POST carrying distinct `head_sha` and `github_sha`."""
    trigger_url = (os.environ.get(TRIGGER_URL_ENV) or "").strip()
    if not trigger_url:
        return False, "trigger_url_unset"
    allowed_hosts = _parse_allowlist_env(ALLOWED_TRIGGER_HOSTS_ENV, DEFAULT_ALLOWED_TRIGGER_HOSTS)
    allowed_paths = _parse_allowlist_env(ALLOWED_TRIGGER_PATHS_ENV, DEFAULT_ALLOWED_TRIGGER_PATHS, is_path=True)
    if allowed_hosts is None or allowed_paths is None:
        return False, "trigger_allowlist_invalid"
    url_err = _validate_trigger_url(trigger_url, allowed_hosts, allowed_paths)
    if url_err is not None:
        return False, url_err
    oidc_url = (os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL") or "").strip()
    oidc_req_token = (os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN") or "").strip()
    audience = (os.environ.get(TRIGGER_AUDIENCE_ENV) or "").strip()
    if not oidc_url or not oidc_req_token:
        return False, "oidc_env_unavailable"
    oidc_err = _validate_oidc_url(oidc_url)
    if oidc_err is not None:
        return False, oidc_err
    aud_err = _validate_audience(audience, allowed_hosts, allowed_paths)
    if aud_err is not None:
        return False, aud_err
    payload_obj, payload_err = _build_trigger_payload(event, github_sha)
    if payload_err is not None or payload_obj is None:
        return False, payload_err or "payload_invalid"
    active_opener = _open_no_redirect if opener is None else opener
    sep = "&" if "?" in oidc_url else "?"
    token_url = f"{oidc_url}{sep}audience={urllib.parse.quote(audience, safe='')}"
    try:
        jwt_token, jwt_err = _fetch_oidc_jwt(token_url, oidc_req_token, active_opener)
        if jwt_err is not None or jwt_token is None:
            return False, jwt_err or "oidc_token_empty"
        trig_req = urllib.request.Request(
            trigger_url,
            data=json.dumps(payload_obj, separators=(",", ":")).encode("utf-8"),
            headers={"Authorization": f"Bearer {jwt_token}", "Content-Type": "application/json", "User-Agent": "aimba-release-owner-gate"},
            method="POST",
        )
        with active_opener(trig_req, timeout=8) as resp:
            geturl = getattr(resp, "geturl", None)
            if callable(geturl) and geturl() != trigger_url:
                return False, "trigger_redirect_refused"
            status = int(getattr(resp, "status", 0))
            return (200 <= status < 300), f"http_{status}"
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        exc.close()
        return False, f"http_{code}"
    except Exception as exc:
        return False, f"trigger_error:{type(exc).__name__}"


def _write_summary(message: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as stream:
                stream.write(message.rstrip() + "\n")
        except OSError:
            pass


def _handle_trigger_outcome(trigger_only: bool, triggered: bool, detail: str, reason: str) -> int | None:
    if triggered:
        print(f"[owner-gate] Immediate review trigger accepted ({detail}, reason={reason}).")
        if trigger_only:
            _write_summary(f"### Owner Gate OIDC Trigger: ACCEPTED\n\n`{detail}`, reason=`{reason}`\n")
        return None
    if trigger_only:
        if detail == "trigger_url_unset":
            print(f"::warning::OIDC trigger skipped ({detail}, reason={reason}).", file=sys.stderr)
            _write_summary(f"### Owner Gate OIDC Trigger: WARNING\n\nSkipped (`{detail}`, reason=`{reason}`)\n")
            return None
        print(f"::error::OIDC trigger failed ({detail}, reason={reason}).", file=sys.stderr)
        _write_summary(f"### Owner Gate OIDC Trigger: FAILED\n\nFailed (`{detail}`, reason=`{reason}`)\n")
        return 1
    if detail != "trigger_url_unset":
        print(f"[owner-gate] WARNING: immediate review trigger skipped/failed ({detail}).", file=sys.stderr)
    return None


def main(argv: list[str] | None = None) -> int:
    raw_args = list(argv if argv is not None else sys.argv[1:])
    trigger_only = "--trigger-only" in raw_args
    args = [a for a in raw_args if a != "--trigger-only"]
    event_path = args[0] if args else os.environ.get("GITHUB_EVENT_PATH", "")
    if not event_path:
        print("::error::Owner Gate failed closed: GITHUB_EVENT_PATH is not set.", file=sys.stderr)
        return 1
    try:
        event = parse_event(event_path)
        pattern = resolve_target_branch_pattern()
        logins = trusted_logins_from_env()
        token = os.environ.get("GITHUB_TOKEN", "")
        api_url = os.environ.get("GITHUB_API_URL", DEFAULT_API_URL)
        skipped = check_skip(
            event, logins, target_branch_pattern=pattern,
            commits_loader=lambda: fetch_pr_commits(repo=event["repo"], pr_number=event["number"], token=token, api_url=api_url),
        )
        if skipped is not None:
            code, msg = skipped
        else:
            comments = fetch_pr_comments(repo=event["repo"], pr_number=event["number"], token=token, api_url=api_url)
            pubkey_pem, require_sig = signing_policy_from_env()
            repo_root = (os.environ.get(GIT_REPO_ROOT_ENV) or "").strip() or os.getcwd()
            base_ref = (os.environ.get(BASE_REF_ENV) or "").strip() or event.get("base_sha") or f"origin/{event['base_ref']}"
            receipts = extract_trusted_receipts(comments, logins, event=event, signing_pubkey_pem=pubkey_pem, require_signature=require_sig)
            code, msg = evaluate_receipts(event, receipts, diff_fingerprint=os.environ.get(DIFF_FP_ENV) or None, repo_root=repo_root, base_ref=base_ref)
            do_trigger, trig_reason = should_trigger_owner_review(receipts, code)
            if do_trigger:
                triggered, trig_detail = trigger_owner_gate_if_configured(event)
                fail_rc = _handle_trigger_outcome(trigger_only, triggered, trig_detail, trig_reason)
                if fail_rc is not None:
                    return fail_rc
            elif trigger_only and code != 0:
                print(f"[owner-gate-trigger] OIDC trigger suppressed ({trig_reason}).")
    except GateError as exc:
        msg = f"Owner Gate failed closed: {exc}"
        print(f"::error::{msg}", file=sys.stderr)
        _write_summary(f"### Owner Gate: FAILED CLOSED\n\n{msg}\n")
        return 1
    if trigger_only:
        print(f"[owner-gate-trigger] trigger-only complete (gate_code={code}): {msg}")
        return 0
    print(("::error::" if code != 0 else "") + msg, file=sys.stderr if code != 0 else sys.stdout)
    _write_summary(f"### Owner Gate: {'BLOCKED' if code != 0 else 'PASSED'}\n\n{msg}\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
