"""Best-effort idempotent GitHub Issue auto-close helpers after Phase 2 main push."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_issue_close", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_issue_close", sys.modules[__name__])

from gh_transient_retry import is_not_found_error, is_rate_limit_error, is_transient_error

_ISSUE_URL_RE = re.compile(
    r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(\d+)\b",
    re.IGNORECASE,
)
_ISSUE_KEYWORD_CLAUSE_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|refs?|references|part\s+of|issues?|tracks?|tracking|relat(?:es?|ed)\s+to)\b"
    r"(?:\s*[:=]\s*|\s+)"
    r"((?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#\d+(?:\s*(?:,|&|\band\b)\s*(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#\d+)*)",
    re.IGNORECASE,
)
_ISSUE_TOKEN_RE = re.compile(r"(?:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+))?#(\d+)\b")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HTML_COMMENT_UNCLOSED_RE = re.compile(r"<!--[\s\S]*\Z")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"(`+)[\s\S]*?\1")
_HTTP_404_RE = re.compile(
    r"\(\s*HTTP\s+404\s*\)|(?:^|[\r\n])\s*HTTP(?:/\d(?:\.\d)?)?\s+404(?:\s+Not\s+Found\b|\s*:|\s*$)",
    re.IGNORECASE,
)
_HTTP_410_RE = re.compile(
    r"\(\s*HTTP\s+410\s*\)|(?:^|[\r\n])\s*HTTP(?:/\d(?:\.\d)?)?\s+410(?:\s+Gone\b|\s*:|\s*$)",
    re.IGNORECASE,
)
_NON_404_410_HTTP_STATUS_RE = re.compile(
    r"\bhttp(?:/\d(?:\.\d)?)?\s*(?!404\b|410\b)[45]\d{2}\b"
    r"|\b(?:500\s+internal\s+server\s+error|401\s+unauthorized|403\s+forbidden|422\s+unprocessable)\b",
    re.IGNORECASE,
)
_PERMANENT_NEGATIVE_ISSUE_REASONS = frozenset({"not_found", "is_pull_request", "number_mismatch"})


def _is_permanent_missing_issue_error(message: str) -> bool:
    """Return True only for explicit HTTP 404/410 responses without transient/5xx/other-4xx errors."""
    text = (message or "").strip()
    if not text:
        return False
    err = RuntimeError(text)
    if _NON_404_410_HTTP_STATUS_RE.search(text) or is_transient_error(err) or is_rate_limit_error(err):
        return False
    return bool(_HTTP_404_RE.search(text) or _HTTP_410_RE.search(text))


def _strip_markdown_non_prose(text: str) -> str:
    """Strip HTML comments, fenced/indented code blocks, and inline code (Fail-Closed on unclosed blocks)."""
    cleaned = _HTML_COMMENT_RE.sub(" ", text)
    kept_lines: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0
    for line in cleaned.splitlines():
        if fence_char is not None:
            close_re = rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$"
            if re.match(close_re, line):
                fence_char = None
                fence_len = 0
            continue
        fence_match = _FENCE_OPEN_RE.match(line)
        if fence_match:
            fence_char = fence_match.group(1)[0]
            fence_len = len(fence_match.group(1))
            continue
        if line.startswith("    ") or line.startswith("\t"):
            continue
        kept_lines.append(line)
    cleaned = "\n".join(kept_lines)
    cleaned = _HTML_COMMENT_UNCLOSED_RE.sub(" ", cleaned)
    cleaned = _INLINE_CODE_RE.sub(" ", cleaned)
    return cleaned


def _parse_text_issue_refs(text: str, target_repo: str) -> List[int]:
    """Extract same-repo issue numbers from explicit keyword refs and full GitHub issue URLs."""
    found: List[int] = []
    if not text:
        return found
    cleaned = _strip_markdown_non_prose(text)
    norm_target = str(target_repo or "").strip().lower()
    for url_match in _ISSUE_URL_RE.finditer(cleaned):
        if not norm_target or not _url_matches_target_repo(url_match.group(0), norm_target):
            continue
        num = int(url_match.group(2))
        if num > 0 and num not in found:
            found.append(num)
    for clause_match in _ISSUE_KEYWORD_CLAUSE_RE.finditer(cleaned):
        for ref_repo, raw_num in _ISSUE_TOKEN_RE.findall(clause_match.group(1)):
            if ref_repo and (not norm_target or ref_repo.strip().lower() != norm_target):
                continue
            num = int(raw_num)
            if num > 0 and num not in found:
                found.append(num)
    return found


def extract_linked_issue_numbers(
    title: str = "",
    body: str = "",
    *,
    repo_name: str = "",
    closing_issue_refs: Any = None,
    pr_number: Optional[int] = None,
) -> List[int]:
    """Extract deduplicated same-repo issue numbers from GraphQL refs and PR title/body."""
    target_repo = str(repo_name or "").strip().lower()
    excluded = pr_number if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0 else None
    ordered: List[int] = []
    for num in _parse_closing_issue_refs(closing_issue_refs, target_repo):
        if num != excluded and num not in ordered:
            ordered.append(num)
    for chunk in (title or "", body or ""):
        for num in _parse_text_issue_refs(chunk, target_repo):
            if num != excluded and num not in ordered:
                ordered.append(num)
    return ordered


def _extract_enrichment_issue_fields(details: Dict[str, Any], repo_name: str, pr_number: int) -> Tuple[str, List[int]]:
    """Validate and extract PR body and same-repo closing issue numbers from enrichment payload."""
    raw_body = details.get("body")
    if raw_body is not None and not isinstance(raw_body, str):
        raise ValueError(f"Malformed body for PR #{pr_number}: expected string or null")
    return raw_body or "", _parse_closing_issue_refs(details.get("closingIssuesReferences"), repo_name)


def make_github_issue_verifier(gh: Any) -> Optional[Callable[[int], Tuple[bool, str]]]:
    """Build a memoized Fail-Closed GitHub issue verifier (exists and is not a PR)."""
    custom = getattr(gh, "verify_issue_exists", None)
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    repo_name = str(getattr(gh, "repo", "") or "").strip()
    if not callable(custom) and not (callable(retry_fn) and repo_name):
        return None
    cache: Dict[int, Tuple[bool, str]] = {}

    def _verify(issue_number: int) -> Tuple[bool, str]:
        if isinstance(issue_number, bool) or not isinstance(issue_number, int) or issue_number <= 0:
            return False, "invalid_issue_number"
        if issue_number in cache:
            return cache[issue_number]
        if callable(custom):
            res = custom(issue_number)
            if isinstance(res, tuple):
                if len(res) != 2 or not isinstance(res[0], bool):
                    return False, "invalid_issue_verifier_result"
                ok_flag, raw_reason = res
                reason = raw_reason if isinstance(raw_reason, str) else str(raw_reason)
                result = (ok_flag, reason)
                if ok_flag is True or (
                    isinstance(raw_reason, str) and raw_reason in _PERMANENT_NEGATIVE_ISSUE_REASONS
                ):
                    cache[issue_number] = result
                return result
            if res is True:
                cache[issue_number] = (True, "ok")
                return cache[issue_number]
            if res is False:
                return False, "issue_verification_failed"
            return False, "invalid_issue_verifier_result"
        try:
            out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
        except RuntimeError as exc:
            msg = str(exc)
            if _is_permanent_missing_issue_error(msg):
                cache[issue_number] = (False, "not_found")
                return cache[issue_number]
            return False, f"api_error:{type(exc).__name__}"
        except Exception as exc:
            return False, f"api_error:{type(exc).__name__}"
        try:
            payload = json.loads(out)
        except (TypeError, ValueError):
            return False, "malformed_api_response"
        if not isinstance(payload, dict):
            return False, "malformed_api_response"
        if "pull_request" in payload:
            cache[issue_number] = (False, "is_pull_request")
            return cache[issue_number]
        if payload.get("number") != issue_number:
            cache[issue_number] = (False, "number_mismatch")
            return cache[issue_number]
        cache[issue_number] = (True, "ok")
        return cache[issue_number]

    return _verify


def verify_pr_issue_binding(
    *,
    pr_number: int,
    title: str = "",
    body: str = "",
    closing_issues: Optional[Sequence[int]] = (),
    closing_issue_refs: Any = None,
    repo_name: str = "",
    issue_verifier: Optional[Callable[[int], Tuple[bool, str]]] = None,
) -> Tuple[bool, str]:
    """Fail-Closed hard gate: every PR must link >=1 valid same-repo Issue (1 Issue -> N PRs allowed)."""
    target_repo = str(repo_name or "").strip().lower()
    excluded = pr_number if isinstance(pr_number, int) and not isinstance(pr_number, bool) and pr_number > 0 else None
    raw_closing: List[Any] = []
    if closing_issues is not None:
        if isinstance(closing_issues, (list, tuple, set, frozenset)) or (
            isinstance(closing_issues, Sequence) and not isinstance(closing_issues, (str, bytes, bytearray))
        ):
            raw_closing = list(closing_issues)
    candidates: List[int] = []
    closing_self_ref = False
    for num in raw_closing + _parse_closing_issue_refs(closing_issue_refs, target_repo):
        if isinstance(num, int) and not isinstance(num, bool) and num > 0:
            if num == excluded:
                closing_self_ref = True
                continue
            if num not in candidates:
                candidates.append(num)
    for num in extract_linked_issue_numbers(title, body, repo_name=target_repo, pr_number=pr_number):
        if num not in candidates:
            candidates.append(num)
    if not candidates:
        if excluded is not None and (
            closing_self_ref or excluded in extract_linked_issue_numbers(title, body, repo_name=target_repo)
        ):
            return False, f"missing_linked_issue: PR #{excluded} cannot reference itself as an issue"
        return False, "missing_linked_issue: PR title/body must reference at least one same-repo issue"
    if issue_verifier is None:
        return False, "linked_issue_verifier_unavailable: cannot verify issue existence without GitHub API verifier"
    failures: List[str] = []
    for num in candidates:
        ok, detail = issue_verifier(num)
        if ok:
            return True, f"linked_issue:#{num}"
        failures.append(f"#{num}({detail})")
    return False, "linked_issue_not_found_or_is_pr: " + ", ".join(failures)


def _extract_repo_full_name(repo_info: Any) -> str:
    """Resolve lowercase ``owner/name`` from a GraphQL repository object, or ``""``."""
    if not isinstance(repo_info, dict):
        return ""
    name_with_owner = repo_info.get("nameWithOwner")
    if isinstance(name_with_owner, str):
        parts = [p.strip() for p in name_with_owner.strip().split("/")]
        if len(parts) == 2 and parts[0] and parts[1]:
            return f"{parts[0]}/{parts[1]}".lower()
        return ""
    owner_info = repo_info.get("owner")
    owner_login = owner_info.get("login") if isinstance(owner_info, dict) else None
    rname = repo_info.get("name")
    if isinstance(owner_login, str) and owner_login.strip() and isinstance(rname, str) and rname.strip():
        return f"{owner_login.strip()}/{rname.strip()}".lower()
    return ""


def _url_matches_target_repo(raw_url: Any, target_repo: str) -> bool:
    """Return True iff ``raw_url`` is an http(s) github.com URL whose ``/owner/repo/...`` prefix matches ``target_repo``."""
    norm_target = str(target_repo or "").strip().lower()
    if not norm_target or not isinstance(raw_url, str) or not raw_url.strip():
        return False
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if (parsed.hostname or "").lower() != "github.com" or parsed.username is not None or parsed.password is not None:
        return False
    parts = [p for p in parsed.path.split("/") if p]
    return len(parts) >= 2 and f"{parts[0]}/{parts[1]}".lower() == norm_target


def _parse_closing_issue_refs(refs: Any, repo_name: str) -> List[int]:
    """Parse same-repo closing issue numbers from GraphQL ``closingIssuesReferences`` (Fail-Closed).

    Requires a non-empty ``repo_name`` and at least one valid repo-identity field
    (``repository`` or ``url``) per entry matching ``repo_name`` case-insensitively;
    entries missing both identity fields or with malformed/mismatched fields are skipped Fail-Closed.
    """
    if not isinstance(refs, list):
        return []
    target_repo = str(repo_name or "").strip().lower()
    if not target_repo:
        return []
    result: List[int] = []
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        has_repo = "repository" in ref
        has_url = "url" in ref
        if not (has_repo or has_url):
            continue
        if has_repo:
            full_repo = _extract_repo_full_name(ref.get("repository"))
            if not full_repo or full_repo != target_repo:
                continue
        if has_url:
            if not _url_matches_target_repo(ref.get("url"), target_repo):
                continue
        num = ref.get("number")
        if isinstance(num, int) and not isinstance(num, bool) and num > 0 and num not in result:
            result.append(num)
    return result


def fetch_pr_closing_issues(gh: Any, pr_number: int) -> Optional[List[int]]:
    """Query same-repo closing issue numbers for a PR via GitHubCLI with transient retry.

    Note: ``gh pr view --json closingIssuesReferences`` uses GitHub's GraphQL connection
    with a per-PR upper bound of 100 linked closing issues.
    """
    repo_name = str(getattr(gh, "repo", "") or "")
    closing_fn = getattr(gh, "get_pr_closing_issues", None)
    if callable(closing_fn):
        nums = closing_fn(pr_number)
        if isinstance(nums, list):
            return [n for n in nums if isinstance(n, int) and not isinstance(n, bool) and n > 0]
        return []
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    if callable(retry_fn) and repo_name:
        out = retry_fn([
            "gh", "pr", "view", str(pr_number), "-R", repo_name,
            "--json", "closingIssuesReferences",
        ])
        payload = json.loads(out)
        refs = payload.get("closingIssuesReferences") if isinstance(payload, dict) else None
        return _parse_closing_issue_refs(refs, repo_name)
    meta_fn = getattr(gh, "get_pr_metadata", None)
    if not callable(meta_fn):
        return None
    meta = meta_fn(pr_number)
    if not isinstance(meta, dict):
        return []
    return _parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name)


def close_issue_if_open(gh: Any, issue_number: int, *, comment: str) -> Optional[str]:
    """Idempotently close an open issue, then post the release-train audit comment.

    Close-before-comment ordering (``PATCH state=closed`` before ``POST /comments``)
    prevents duplicate comment spam if a crash occurs mid-operation and Phase 2 recovery
    re-runs: once closed, subsequent runs observe ``state != "open"`` and return
    ``"already_closed"`` without posting another comment.

    Best-effort contract: callers handle per-issue exceptions without retrying individual
    issue failures or blocking promotion completion.
    """
    if getattr(gh, "dry_run", False):
        return "dry_run"
    custom_close = getattr(gh, "close_issue_if_open", None)
    if callable(custom_close):
        return str(custom_close(issue_number, comment=comment))
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    repo_name = str(getattr(gh, "repo", "") or "")
    if not callable(retry_fn) or not repo_name:
        return None
    try:
        out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
    except RuntimeError as exc:
        if is_not_found_error(str(exc)):
            return "not_found"
        raise
    payload = json.loads(out)
    if not isinstance(payload, dict) or "pull_request" in payload:
        return "not_found"
    state = str(payload.get("state") or "").strip().lower()
    if state != "open":
        return "already_closed"
    retry_fn(
        ["gh", "api", "-X", "PATCH", f"repos/{repo_name}/issues/{issue_number}", "--input", "-"],
        input_text=json.dumps({"state": "closed", "state_reason": "completed"}),
    )
    retry_fn(
        ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/comments", "--input", "-"],
        input_text=json.dumps({"body": comment}),
    )
    return "closed"


def _close_linked_issues_after_main_push(
    gh: Any,
    accepted_prs: Sequence[Any],
    target_sha: str,
    release_tag: str,
) -> Dict[str, Any]:
    """Best-effort idempotent close of open closingIssuesReferences after main push succeeds.

    Contract:
    - Subject to GitHub GraphQL's 100-item ``closingIssuesReferences`` limit per PR.
    - Single-issue failure does not retry (beyond transient transport retry inside ``gh``)
      and never blocks Phase 2 completion; failures are logged to stderr and recorded in
      ``summary["failed"]``.
    """
    summary: Dict[str, Any] = {"closed": [], "already_closed": [], "skipped": [], "failed": []}
    can_close = callable(getattr(gh, "close_issue_if_open", None)) or (
        callable(getattr(gh, "_run_with_transient_retry", None)) and bool(getattr(gh, "repo", ""))
    )
    if not accepted_prs or not can_close:
        return summary
    issue_to_prs: Dict[int, List[int]] = {}
    for raw_pr in accepted_prs:
        if isinstance(raw_pr, bool) or not isinstance(raw_pr, int) or raw_pr <= 0:
            continue
        try:
            linked = fetch_pr_closing_issues(gh, raw_pr)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(
                f"WARNING: failed to query closingIssuesReferences for PR #{raw_pr}: {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"pr_number": raw_pr, "error": err})
            continue
        if linked is None:
            return summary
        for issue_num in linked:
            prs_for_issue = issue_to_prs.setdefault(issue_num, [])
            if raw_pr not in prs_for_issue:
                prs_for_issue.append(raw_pr)
    for issue_num, pr_nums in issue_to_prs.items():
        pr_refs = ", ".join(f"#{n}" for n in pr_nums)
        comment = (
            f"Automatically closed by release train after promotion to `main`.\n\n"
            f"- Promoted PR(s): {pr_refs}\n"
            f"- `main` commit: `{target_sha}`\n"
            f"- Release tag: `{release_tag}`"
        )
        try:
            status = close_issue_if_open(gh, issue_num, comment=comment)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(
                f"WARNING: failed to close linked issue #{issue_num} (PR {pr_refs}): {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"issue": issue_num, "prs": pr_nums, "error": err})
            continue
        if status == "closed":
            summary["closed"].append(issue_num)
        elif status == "already_closed":
            summary["already_closed"].append(issue_num)
        elif status is not None:
            summary["skipped"].append({"issue": issue_num, "status": str(status)})
    return summary


ISSUE_BOUNCE_BACK_LABEL = "release-ejected"

_ISSUE_KEYWORD_RE = re.compile(
    r"(?i)\b(?:refs?|closes?|closed|fixes?|fixed|resolves?|resolved)\s*[:#]?\s*(#[0-9]+(?:\s*[,/&]\s*#[0-9]+)*)"
)
_RELATED_ISSUE_LINE_RE = re.compile(
    r"(?im)^\s*[-*]?\s*related\s+issue(?:\(s\))?\s*:\s*(.+)$"
)
_PER_ISSUE_TABLE_ROW_RE = re.compile(r"(?m)^\s*\|\s*#([0-9]+)\s*\|")
_HASH_NUM_RE = re.compile(r"#([0-9]+)")


def extract_issue_numbers_from_text(text: str, *, exclude_pr: Optional[int] = None) -> List[int]:
    """Extract explicitly referenced same-repo issue numbers from PR title/body text.

    Captures ``Refs/Closes/Fixes/Resolves #N``, ``Related issue(s): #N``, and
    Per-Issue evidence table rows ``| #N | ... |`` while avoiding unrelated PR
    cross-references like ``Related PR(s): #N`` or ``supersedes #N``.
    """
    if not isinstance(text, str) or not text.strip():
        return []
    found: List[int] = []

    def _add(raw_num: str) -> None:
        num = int(raw_num)
        if num > 0 and num != exclude_pr and num not in found:
            found.append(num)

    for match in _ISSUE_KEYWORD_RE.finditer(text):
        for num_match in _HASH_NUM_RE.finditer(match.group(1)):
            _add(num_match.group(1))
    for match in _RELATED_ISSUE_LINE_RE.finditer(text):
        for num_match in _HASH_NUM_RE.finditer(match.group(1)):
            _add(num_match.group(1))
    for match in _PER_ISSUE_TABLE_ROW_RE.finditer(text):
        _add(match.group(1))
    return found


def fetch_pr_linked_issues(gh: Any, pr_number: int) -> List[int]:
    """Resolve all same-repo original Issue numbers linked to ``pr_number``.

    Combines GraphQL ``closingIssuesReferences`` with explicit issue links in
    PR title/body (essential for ``release/*`` PRs using ``Refs #N``).
    """
    custom_fn = getattr(gh, "get_pr_linked_issues", None)
    if callable(custom_fn):
        nums = custom_fn(pr_number)
        if isinstance(nums, list):
            return [
                n for n in nums
                if isinstance(n, int) and not isinstance(n, bool) and n > 0 and n != pr_number
            ]
        return []

    repo_name = str(getattr(gh, "repo", "") or "")
    result: List[int] = []

    def _extend(nums: Sequence[int]) -> None:
        for num in nums:
            if isinstance(num, int) and not isinstance(num, bool) and num > 0 and num != pr_number and num not in result:
                result.append(num)

    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    if callable(retry_fn) and repo_name:
        out = retry_fn([
            "gh", "pr", "view", str(pr_number), "-R", repo_name,
            "--json", "closingIssuesReferences,title,body",
        ])
        if isinstance(out, str) and out.strip():
            payload = json.loads(out)
            if isinstance(payload, dict):
                _extend(_parse_closing_issue_refs(payload.get("closingIssuesReferences"), repo_name))
                title = str(payload.get("title") or "")
                body = str(payload.get("body") or "")
                _extend(extract_issue_numbers_from_text(f"{title}\n{body}", exclude_pr=pr_number))
        return result

    meta_fn = getattr(gh, "get_pr_metadata", None)
    if callable(meta_fn):
        meta = meta_fn(pr_number)
        if isinstance(meta, dict):
            _extend(_parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name))
            title = str(meta.get("title") or "")
            body = str(meta.get("body") or "")
            _extend(extract_issue_numbers_from_text(f"{title}\n{body}", exclude_pr=pr_number))
    return result


def _bounce_back_marker(pr_number: int, reason: str) -> str:
    digest = hashlib.sha256(str(reason or "").strip().encode("utf-8")).hexdigest()[:12]
    return f"<!-- aimba-release-bounce-back:pr={pr_number}:reason={digest} -->"


def bounce_back_issue(
    gh: Any,
    issue_number: int,
    *,
    pr_number: int,
    reason: str,
    label: str = ISSUE_BOUNCE_BACK_LABEL,
) -> Optional[str]:
    """Mark a linked original Issue as bounced-back from the release train (idempotent).

    - Skips pull requests (verifies ``"pull_request" not in payload``).
    - Reopens the issue if it was closed.
    - Applies ``label`` (default ``release-ejected``) if not already present.
    - Posts a structured bounce-back comment once per ``(pr_number, reason)``.
    """
    if getattr(gh, "dry_run", False):
        return "dry_run"
    custom_bounce = getattr(gh, "bounce_back_issue", None)
    if callable(custom_bounce):
        return str(custom_bounce(issue_number, pr_number=pr_number, reason=reason, label=label))
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    repo_name = str(getattr(gh, "repo", "") or "")
    if not callable(retry_fn) or not repo_name:
        return None
    try:
        out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
    except RuntimeError as exc:
        if is_not_found_error(str(exc)):
            return "not_found"
        raise
    if not isinstance(out, str) or not out.strip():
        return "not_found"
    payload = json.loads(out)
    if not isinstance(payload, dict) or "pull_request" in payload:
        return "not_found"

    reopened = False
    state = str(payload.get("state") or "").strip().lower()
    if state != "open":
        retry_fn(
            ["gh", "api", "-X", "PATCH", f"repos/{repo_name}/issues/{issue_number}", "--input", "-"],
            input_text=json.dumps({"state": "open", "state_reason": "reopened"}),
        )
        reopened = True

    existing_labels = {
        str(lbl.get("name") or "").strip()
        for lbl in (payload.get("labels") or [])
        if isinstance(lbl, dict)
    }
    if label and label not in existing_labels:
        retry_fn(
            ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/labels", "--input", "-"],
            input_text=json.dumps({"labels": [label]}),
        )

    marker = _bounce_back_marker(pr_number, reason)
    comments_out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}/comments?per_page=100"])
    if isinstance(comments_out, str) and comments_out.strip():
        comments = json.loads(comments_out)
        if isinstance(comments, list) and any(
            isinstance(c, dict) and marker in str(c.get("body") or "")
            for c in comments
        ):
            return "reopened_already_bounced" if reopened else "already_bounced"

    body = (
        f"**[Release Train Bounce-Back / 发布列车打回]** "
        f"Linked PR #{pr_number} failed to promote to `main` and has been marked `{label}`.\n\n"
        f"- Rejected PR: #{pr_number}\n"
        f"- Reason: {reason}\n"
        f"- Required Action: Fix the blocking defect or conflict on a clean PR linked to this issue so the release train can promote it to `main`.\n\n"
        f"{marker}"
    )
    retry_fn(
        ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/comments", "--input", "-"],
        input_text=json.dumps({"body": body}),
    )
    return "reopened_and_bounced" if reopened else "bounced"


def bounce_back_linked_issues(
    gh: Any,
    pr_number: int,
    reason: str,
    *,
    label: str = ISSUE_BOUNCE_BACK_LABEL,
) -> Dict[str, Any]:
    """Best-effort bounce-back on every original Issue linked to a failed/ejected PR."""
    summary: Dict[str, Any] = {
        "bounced": [],
        "reopened": [],
        "already_bounced": [],
        "skipped": [],
        "failed": [],
    }
    if getattr(gh, "dry_run", False):
        return summary
    can_bounce = callable(getattr(gh, "bounce_back_issue", None)) or (
        callable(getattr(gh, "_run_with_transient_retry", None)) and bool(getattr(gh, "repo", ""))
    )
    if not can_bounce:
        return summary
    try:
        linked_issues = fetch_pr_linked_issues(gh, pr_number)
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        print(
            f"WARNING: failed to resolve linked issues for bounced-back PR #{pr_number}: {err}",
            file=sys.stderr,
        )
        summary["failed"].append({"pr_number": pr_number, "error": err})
        return summary

    for issue_num in linked_issues:
        try:
            status = bounce_back_issue(gh, issue_num, pr_number=pr_number, reason=reason, label=label)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(
                f"WARNING: failed to bounce back linked issue #{issue_num} for PR #{pr_number}: {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"issue": issue_num, "pr_number": pr_number, "error": err})
            continue
        if status == "reopened_and_bounced":
            summary["reopened"].append(issue_num)
            summary["bounced"].append(issue_num)
        elif status == "bounced":
            summary["bounced"].append(issue_num)
        elif status in ("already_bounced", "reopened_already_bounced"):
            if status == "reopened_already_bounced":
                summary["reopened"].append(issue_num)
            summary["already_bounced"].append(issue_num)
        elif status is not None:
            summary["skipped"].append({"issue": issue_num, "status": str(status)})
    return summary
