#!/usr/bin/env python3
"""Fail-closed multi-repo release-train boarding preflight for non-draft target PRs."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

try:
    from markdown_strip import parse_iso_calendar_date, strip_markdown_blocks
    from release_diff_fingerprint import compute_pr_diff_fingerprint, is_git_ancestor, pr_diff_fingerprint_matches
except ModuleNotFoundError:
    from scripts.reusable.markdown_strip import parse_iso_calendar_date, strip_markdown_blocks
    from scripts.reusable.release_diff_fingerprint import compute_pr_diff_fingerprint, is_git_ancestor, pr_diff_fingerprint_matches

DEFAULT_API_URL = "https://api.github.com"
TIMEOUT_SECONDS = 20
MAX_COMMENT_PAGES = 50
MAX_GITHUB_API_BYTES = 10 * 1024 * 1024
GIT_REPO_ROOT_ENV = "AIMBA_GIT_REPO_ROOT"
BASE_REF_ENV = "AIMBA_BASE_REF"
TARGET_BRANCH_PATTERN_ENV = "AIMBA_TARGET_BRANCH_PATTERN"
DEFAULT_TARGET_BRANCH_PATTERN = r"^release/"
TRUSTED_COMMENT_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
TRUSTED_LOGINS_ENV = "AIMBA_BOARDING_PREFLIGHT_TRUSTED_LOGINS"
OWNER_GATE_TRUSTED_LOGINS_ENV = "AIMBA_OWNER_GATE_TRUSTED_LOGINS"
BLOCKING_LABELS = frozenset({"release-ejected", "release-train-ejected", "do-not-merge", "needs-owner-triage", "owner-reject", "owner-rejected"})
READY_FOR_RELEASE_LABEL = "ready-for-release"
REQUIRED_VERDICT = "APPROVE_2X"
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SYNC_BRANCH_RE = re.compile(r"^sync/main-to-release-(\d{4}-\d{2}-\d{2})$")
SESSION_UUID_RE = re.compile(r"^(?:so-mcp:)?(?P<uuid>[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$", re.IGNORECASE)
NIL_UUID = "00000000-0000-0000-0000-000000000000"
CONV_SESSION_RE = re.compile(r"^conv_[0-9a-fA-F]{32,}$", re.IGNORECASE)
SES_SESSION_RE = re.compile(r"^ses_[A-Za-z0-9]{26}$")
NAMED_WORKER_SESSION_RE = re.compile(r"^(?:opencode|gemini|independent-coldstart)-(?P<suffix>[A-Za-z0-9][A-Za-z0-9._-]{2,63})$", re.IGNORECASE)
NAMED_REVIEWER_SESSION_RE = re.compile(r"^(?:gemini|independent-coldstart)-(?P<suffix>[A-Za-z0-9][A-Za-z0-9._-]{2,63})$", re.IGNORECASE)
EVIDENCE_LINE_RE = re.compile(r"^[ \t]*<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(?P<payload>\{[^\r\n]*\})\s*-->[ \t]*$")
PLACEHOLDER_RE = re.compile(r"^(?:<[^>]+>|tbd|todo|n/a|none|null|placeholder|unknown)$", re.IGNORECASE)


class PreflightError(Exception):
    """Fail-closed metadata or GitHub API error."""


@dataclass(frozen=True)
class ReviewEvidence:
    head_sha: str
    worker_session: str
    reviewer_1: str
    reviewer_2: str
    verdict: str


def resolve_target_branch_pattern(raw: str | None = None) -> re.Pattern[str]:
    pat = (os.environ.get(TARGET_BRANCH_PATTERN_ENV, DEFAULT_TARGET_BRANCH_PATTERN) if raw is None else raw).strip()
    if not pat or len(pat) > 256:
        raise PreflightError(f"Invalid {TARGET_BRANCH_PATTERN_ENV}: {pat!r}")
    try:
        return re.compile(pat)
    except re.error as exc:
        raise PreflightError(f"Invalid regex in {TARGET_BRANCH_PATTERN_ENV}: {exc}") from exc


def _req_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise PreflightError(f"Invalid {field}")
    return value


def _parse_labels(raw_labels: Any) -> list[str]:
    if not isinstance(raw_labels, list):
        raise PreflightError("Invalid pull_request.labels")
    labels: list[str] = []
    for item in raw_labels:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            raise PreflightError("Invalid pull_request.labels entry")
        name = item["name"].strip().lower()
        if name:
            labels.append(name)
    return labels


def parse_event(path: str) -> dict[str, Any]:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PreflightError(f"Cannot read event JSON {path!r}: {exc}") from exc
    pr = raw.get("pull_request") if isinstance(raw, dict) else None
    if not isinstance(pr, dict):
        raise PreflightError("Missing pull_request object in event payload")
    number = pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise PreflightError("Invalid pull_request.number")
    base, head = pr.get("base"), pr.get("head")
    if not isinstance(base, dict) or not isinstance(head, dict):
        raise PreflightError("Missing pull_request.base or pull_request.head")
    base_ref = _req_str(base.get("ref"), "pull_request.base.ref")
    raw_base_sha = base.get("sha")
    base_sha = raw_base_sha.strip().lower() if isinstance(raw_base_sha, str) and SHA_RE.fullmatch(raw_base_sha.strip()) else None
    head_ref = _req_str(head.get("ref"), "pull_request.head.ref")
    head_sha = _req_str(head.get("sha"), "pull_request.head.sha")
    if not SHA_RE.fullmatch(head_sha):
        raise PreflightError(f"Invalid pull_request.head.sha: {head_sha!r}")
    base_repo = _req_str((base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), dict) else None, "pull_request.base.repo.full_name")
    head_repo = _req_str((head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), dict) else None, "pull_request.head.repo.full_name")
    draft = pr.get("draft", False)
    if not isinstance(draft, bool):
        raise PreflightError("Invalid pull_request.draft")
    return {
        "number": number, "base_ref": base_ref, "base_sha": base_sha, "head_ref": head_ref,
        "head_sha": head_sha.lower(), "repo": base_repo, "is_same_repo": head_repo.casefold() == base_repo.casefold(),
        "draft": draft, "labels": _parse_labels(pr.get("labels", [])),
    }


def is_valid_sync_branch(ref: str) -> bool:
    match = SYNC_BRANCH_RE.fullmatch(ref)
    return bool(match and parse_iso_calendar_date(match.group(1)) is not None)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _open_no_redirect(req: urllib.request.Request, timeout: int = TIMEOUT_SECONDS) -> Any:
    return urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout)


def _read_bounded_json(resp: Any, expected_url: str, page: int, max_bytes: int = MAX_GITHUB_API_BYTES) -> Any:
    geturl = getattr(resp, "geturl", None)
    if callable(geturl):
        final_url = geturl()
        if final_url and final_url != expected_url:
            raise PreflightError(f"Refused redirect while fetching PR comments (page {page})")
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise PreflightError(f"GitHub API comments response exceeded {max_bytes} bytes on page {page}")
    return json.loads(raw.decode("utf-8"))


def fetch_pr_comments(
    repo: str, pr_number: int, token: str, api_url: str = DEFAULT_API_URL,
    opener: Callable[..., Any] | None = None,
) -> list[dict[str, Any]]:
    if not token or not token.strip():
        raise PreflightError("GITHUB_TOKEN is required to read PR comments for AIMBA_REVIEW_EVIDENCE")
    headers = {
        "Accept": "application/vnd.github+json", "Authorization": f"Bearer {token.strip()}",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "aimba-release-boarding-preflight",
    }
    all_comments: list[dict[str, Any]] = []
    base = api_url.rstrip("/")
    active_opener = _open_no_redirect if opener is None else opener
    for page in range(1, MAX_COMMENT_PAGES + 1):
        url = f"{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100&page={page}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with active_opener(req, timeout=TIMEOUT_SECONDS) as resp:
                data = _read_bounded_json(resp, url, page)
        except (urllib.error.URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise PreflightError(f"Failed to fetch PR comments (page {page}): {exc}") from exc
        if not isinstance(data, list):
            raise PreflightError(f"Unexpected GitHub API comments response on page {page}")
        all_comments.extend(data)
        if len(data) < 100:
            return all_comments
    raise PreflightError(f"PR comment pagination exceeded {MAX_COMMENT_PAGES} pages")


def trusted_logins_from_env() -> frozenset[str]:
    extra = ",".join(os.environ.get(name, "") for name in (TRUSTED_LOGINS_ENV, OWNER_GATE_TRUSTED_LOGINS_ENV))
    return DEFAULT_TRUSTED_LOGINS | {s.strip().lower() for s in extra.split(",") if s.strip()}


def is_trusted_evidence_comment(comment: Any, trusted_logins: frozenset[str] | None = None) -> bool:
    if not isinstance(comment, dict):
        return False
    if str(comment.get("author_association") or "").strip().upper() in TRUSTED_COMMENT_ASSOCIATIONS:
        return True
    user = comment.get("user")
    login = user.get("login").strip().lower() if isinstance(user, dict) and isinstance(user.get("login"), str) else ""
    logins = DEFAULT_TRUSTED_LOGINS if trusted_logins is None else trusted_logins
    return bool(login) and login in logins


def _canonical_session_key(session_id: str) -> str:
    match = SESSION_UUID_RE.fullmatch(session_id)
    return match.group("uuid").lower() if match else session_id.casefold()


def _valid_session_id(value: Any, field: str) -> tuple[str | None, str | None]:
    if not isinstance(value, str):
        return None, f"{field} must be a non-empty string"
    cleaned = value.strip()
    if not cleaned or PLACEHOLDER_RE.fullmatch(cleaned):
        return None, f"{field} is empty or placeholder ({value!r})"
    uuid_match = SESSION_UUID_RE.fullmatch(cleaned)
    if uuid_match:
        return (None, f"{field} must not be nil UUID") if uuid_match.group("uuid").lower() == NIL_UUID else (cleaned, None)
    if CONV_SESSION_RE.fullmatch(cleaned) or SES_SESSION_RE.fullmatch(cleaned):
        return cleaned, None
    named_re = NAMED_WORKER_SESSION_RE if field == "worker_session" else NAMED_REVIEWER_SESSION_RE
    named_match = named_re.fullmatch(cleaned)
    if named_match and not PLACEHOLDER_RE.fullmatch(named_match.group("suffix")):
        return cleaned, None
    return None, f"{field} must be a valid session identifier, got {value!r}"


def _distinct_pair_error(payload: dict[str, Any], k1: str, k2: str, *, lower: bool) -> str | None:
    v1, v2 = payload.get(k1), payload.get(k2)
    if isinstance(v1, str) and isinstance(v2, str) and v1.strip() and v2.strip():
        a = v1.strip().lower() if lower else v1.strip().casefold()
        b = v2.strip().lower() if lower else v2.strip().casefold()
        if a == b:
            return f"{k1} and {k2} must be distinct"
    return None


def validate_evidence_payload(raw_json: str) -> tuple[ReviewEvidence | None, str | None]:
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON ({exc.msg})"
    if not isinstance(payload, dict):
        return None, "payload must be a JSON object"
    if payload.get("verdict") != REQUIRED_VERDICT:
        return None, f"verdict must be {REQUIRED_VERDICT!r}, got {payload.get('verdict')!r}"
    head_sha = payload.get("head_sha")
    if not isinstance(head_sha, str) or not SHA_RE.fullmatch(head_sha.strip()):
        return None, f"head_sha must be a 40-char hex SHA, got {head_sha!r}"
    sessions: dict[str, str] = {}
    for field in ("worker_session", "reviewer_1", "reviewer_2"):
        val, err = _valid_session_id(payload.get(field), field)
        if err is not None or val is None:
            return None, err or f"invalid {field}"
        sessions[field] = val
    if len({_canonical_session_key(v) for v in sessions.values()}) != 3:
        return None, "worker_session, reviewer_1, and reviewer_2 must be pairwise distinct"
    for k1, k2, is_lower in (("reviewer_1_account", "reviewer_2_account", False), ("reviewer_1_reply_sha256", "reviewer_2_reply_sha256", True)):
        pair_err = _distinct_pair_error(payload, k1, k2, lower=is_lower)
        if pair_err is not None:
            return None, pair_err
    return ReviewEvidence(head_sha.strip().lower(), sessions["worker_session"], sessions["reviewer_1"], sessions["reviewer_2"], REQUIRED_VERDICT), None


def _extract_raw_head_sha(raw_json: str) -> str | None:
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError:
        return None
    raw_sha = payload.get("head_sha") if isinstance(payload, dict) else None
    return raw_sha.strip().lower() if isinstance(raw_sha, str) and SHA_RE.fullmatch(raw_sha.strip()) else None


def extract_review_evidence_with_timeline(
    comments: list[dict[str, Any]], *, trusted_logins: frozenset[str] | None = None,
) -> tuple[list[ReviewEvidence], list[str], list[tuple[str | None, str | None]]]:
    valid: list[ReviewEvidence] = []
    errors: list[str] = []
    timeline: list[tuple[str | None, str | None]] = []
    for comment in comments:
        if not is_trusted_evidence_comment(comment, trusted_logins) or not isinstance(comment.get("body"), str):
            continue
        for line in strip_markdown_blocks(comment["body"]):
            match = EVIDENCE_LINE_RE.fullmatch(line)
            if not match:
                continue
            ev, err = validate_evidence_payload(match.group("payload"))
            if ev is not None:
                valid.append(ev)
                timeline.append((ev.head_sha, None))
            elif err is not None:
                errors.append(err)
                timeline.append((_extract_raw_head_sha(match.group("payload")), err))
    return valid, errors, timeline


def _subsequent_rejection(pr_num: int, pr_head: str, timeline: list[tuple[str | None, str | None]], after_idx: int, repo_root: Path | str | None) -> tuple[int, str] | None:
    for sha, err in reversed(timeline[after_idx + 1:]):
        if err is None:
            continue
        if sha is None:
            return 1, f"BLOCKED: PR #{pr_num} subsequent AIMBA_REVIEW_EVIDENCE has invalid/missing head_sha ({err})."
        if sha == pr_head or is_git_ancestor(repo_root, sha, pr_head):
            scope = "current" if sha == pr_head else "ancestor"
            return 1, f"BLOCKED: PR #{pr_num} latest AIMBA_REVIEW_EVIDENCE for {scope} HEAD {sha[:12]} is invalid/rejected ({err})."
    return None


def _evaluate_valid_evidence(
    event: dict[str, Any], valid: list[ReviewEvidence], timeline: list[tuple[str | None, str | None]],
    *, repo_root: Path | str | None, base_ref: str | None,
) -> tuple[int, str]:
    pr_num, pr_head = event["number"], event["head_sha"].lower()
    matching = [ev for ev in valid if ev.head_sha == pr_head]
    if matching:
        chosen = matching[-1]
        chosen_idx = max(i for i, e in enumerate(timeline) if e[0] == pr_head and e[1] is None)
        blocked = _subsequent_rejection(pr_num, pr_head, timeline, chosen_idx, repo_root)
        return blocked if blocked is not None else (0, f"PASSED: PR #{pr_num} boarding preflight satisfied (HEAD {pr_head[:12]}).")
    latest = valid[-1]
    latest_idx = max(i for i, e in enumerate(timeline) if e[0] == latest.head_sha and e[1] is None)
    blocked = _subsequent_rejection(pr_num, pr_head, timeline, latest_idx, repo_root)
    if blocked is not None:
        return blocked
    eff_base_ref = (base_ref or "").strip() or event.get("base_sha") or f"origin/{event['base_ref']}"
    if is_git_ancestor(repo_root, latest.head_sha, pr_head):
        ev_fp = compute_pr_diff_fingerprint(repo_root, eff_base_ref, latest.head_sha)
        cur_fp = compute_pr_diff_fingerprint(repo_root, eff_base_ref, pr_head)
        if pr_diff_fingerprint_matches(ev_fp, cur_fp):
            assert cur_fp is not None
            return 0, f"PASSED: PR #{pr_num} satisfied via diff-fingerprint inheritance ({latest.head_sha[:12]} -> {pr_head[:12]}, fp={cur_fp[:12]})."
    return 1, f"BLOCKED: PR #{pr_num} latest valid AIMBA_REVIEW_EVIDENCE targets {latest.head_sha[:12]}, not current HEAD {pr_head[:12]}."


def evaluate_preflight(
    event: dict[str, Any], *, comments_loader: Callable[[], list[dict[str, Any]]] | None = None,
    repo_root: Path | str | None = None, base_ref: str | None = None,
    trusted_logins: frozenset[str] | None = None, target_branch_pattern: re.Pattern[str] | None = None,
) -> tuple[int, str]:
    if event["draft"]:
        return 0, f"Skipped: PR #{event['number']} is a draft."
    pr_num, pr_head, labels = event["number"], event["head_sha"].lower(), set(event["labels"])
    blocking_present = sorted(BLOCKING_LABELS & labels)
    if blocking_present:
        return 1, f"BLOCKED: PR #{pr_num} carries blocking label(s): {', '.join(blocking_present)}."
    pattern = target_branch_pattern if target_branch_pattern is not None else re.compile(DEFAULT_TARGET_BRANCH_PATTERN)
    if not pattern.search(event["base_ref"]):
        return 0, f"Skipped: base_ref {event['base_ref']!r} does not match target branch pattern."
    if READY_FOR_RELEASE_LABEL not in labels:
        return 0, f"PASSED (WIP): PR #{pr_num} has no blocking labels and lacks '{READY_FOR_RELEASE_LABEL}'."
    if comments_loader is None:
        raise PreflightError("comments_loader is required when ready-for-release label is present")
    comments = comments_loader()
    logins = trusted_logins_from_env() if trusted_logins is None else trusted_logins
    valid, errors, timeline = extract_review_evidence_with_timeline(comments, trusted_logins=logins)
    head_tl = [entry for entry in timeline if entry[0] == pr_head]
    if head_tl and head_tl[-1][1] is not None:
        return 1, f"BLOCKED: PR #{pr_num} latest AIMBA_REVIEW_EVIDENCE for current HEAD {pr_head[:12]} is invalid/rejected ({head_tl[-1][1]})."
    if valid:
        return _evaluate_valid_evidence(event, valid, timeline, repo_root=repo_root, base_ref=base_ref)
    if errors:
        return 1, f"BLOCKED: PR #{pr_num} found no valid AIMBA_REVIEW_EVIDENCE (errors: {'; '.join(dict.fromkeys(errors))})."
    return 1, f"BLOCKED: PR #{pr_num} is labeled '{READY_FOR_RELEASE_LABEL}' but lacks a valid trusted AIMBA_REVIEW_EVIDENCE comment for HEAD {pr_head}."


def _write_summary(message: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        try:
            with open(summary_path, "a", encoding="utf-8") as stream:
                stream.write(message.rstrip() + "\n")
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    event_path = args[0] if args else os.environ.get("GITHUB_EVENT_PATH", "")
    if not event_path:
        print("::error::Release Boarding Preflight failed closed: GITHUB_EVENT_PATH is not set.", file=sys.stderr)
        return 1
    try:
        event = parse_event(event_path)
        pattern = resolve_target_branch_pattern()
        token = os.environ.get("GITHUB_TOKEN", "")
        api_url = os.environ.get("GITHUB_API_URL", DEFAULT_API_URL)
        repo_root = (os.environ.get(GIT_REPO_ROOT_ENV) or "").strip() or os.getcwd()
        base_ref = (os.environ.get(BASE_REF_ENV) or "").strip() or event.get("base_sha") or f"origin/{event['base_ref']}"
        code, msg = evaluate_preflight(
            event,
            comments_loader=lambda: fetch_pr_comments(repo=event["repo"], pr_number=event["number"], token=token, api_url=api_url),
            repo_root=repo_root, base_ref=base_ref, target_branch_pattern=pattern,
        )
    except PreflightError as exc:
        msg = f"Release Boarding Preflight failed closed: {exc}"
        print(f"::error::{msg}", file=sys.stderr)
        _write_summary(f"### Release Boarding Preflight: FAILED CLOSED\n\n{msg}\n")
        return 1
    print(("::error::" if code != 0 else "") + msg, file=sys.stderr if code != 0 else sys.stdout)
    _write_summary(f"### Release Boarding Preflight: {'BLOCKED' if code != 0 else 'PASSED'}\n\n{msg}\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
