"""Fail-Closed PR-to-Issue binding extraction and GitHub API verification helpers."""
from __future__ import annotations

import json
import logging
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_issue_binding", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_issue_binding", sys.modules[__name__])

from gh_transient_retry import is_rate_limit_error, is_transient_error

_LOGGER = logging.getLogger(__name__)
ISSUE_BINDING_EXEMPTION_LABEL = "no-issue-required"

_ISSUE_URL_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(\d+)\b", re.IGNORECASE)
_ISSUE_KEYWORD_CLAUSE_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|refs?|references|part\s+of|issues?|tracks?|tracking|relat(?:es?|ed)\s+to)\b"
    r"(?:\s*[:=]\s*|\s+)((?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#\d+(?:\s*(?:,|&|/|\band\b)\s*(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#\d+)*)",
    re.IGNORECASE,
)
_ISSUE_TOKEN_RE = re.compile(r"(?:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+))?#(\d+)\b")
_RELATED_ISSUE_LINE_RE = re.compile(r"(?im)^\s*[-*]?\s*related\s+issue(?:\(s\))?\s*:\s*(.+)$")
_PER_ISSUE_TABLE_ROW_RE = re.compile(r"(?m)^\s*\|\s*#(\d+)\s*\|")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_HTML_COMMENT_UNCLOSED_RE = re.compile(r"<!--[\s\S]*\Z")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_INLINE_CODE_RE = re.compile(r"(`+)[\s\S]*?\1")
_UNCLOSED_INLINE_CODE_RE = re.compile(r"`[^\n]*")
_HTTP_404_410_RE = re.compile(
    r"\(\s*HTTP\s+(?:404|410)\s*\)|(?:^|[\r\n])\s*HTTP(?:/\d(?:\.\d)?)?\s+(?:404(?:\s+Not\s+Found\b|\s*:|\s*$)|410(?:\s+Gone\b|\s*:|\s*$))",
    re.IGNORECASE,
)
_NON_404_410_HTTP_STATUS_RE = re.compile(
    r"\bhttp(?:/\d(?:\.\d)?)?\s*(?!404\b|410\b)[45]\d{2}\b|\b(?:500\s+internal\s+server\s+error|401\s+unauthorized|403\s+forbidden|422\s+unprocessable)\b",
    re.IGNORECASE,
)
_PERMANENT_NEGATIVE_ISSUE_REASONS = frozenset({"not_found", "is_pull_request", "number_mismatch"})


def _is_positive_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _append_unique(items: List[int], num: int, *, excluded: Optional[int] = None) -> None:
    if num > 0 and num != excluded and num not in items:
        items.append(num)


def _is_permanent_missing_issue_error(message: str) -> bool:
    """Return True only for explicit HTTP 404/410 responses without transient/5xx/other-4xx errors."""
    text = (message or "").strip()
    if not text:
        return False
    err = RuntimeError(text)
    if _NON_404_410_HTTP_STATUS_RE.search(text) or is_transient_error(err) or is_rate_limit_error(err):
        return False
    return bool(_HTTP_404_410_RE.search(text))


def _strip_markdown_non_prose(text: str) -> str:
    """Strip fenced/indented code blocks, HTML comments, and inline code (Fail-Closed on unclosed spans)."""
    kept_lines: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0
    for line in text.splitlines():
        if fence_char is not None:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line):
                fence_char, fence_len = None, 0
            continue
        fence_match = _FENCE_OPEN_RE.match(line)
        if fence_match:
            fence_char, fence_len = fence_match.group(1)[0], len(fence_match.group(1))
            continue
        if not (line.startswith("    ") or line.startswith("\t")):
            kept_lines.append(line)
    cleaned = _HTML_COMMENT_UNCLOSED_RE.sub(" ", _HTML_COMMENT_RE.sub(" ", "\n".join(kept_lines)))
    return _UNCLOSED_INLINE_CODE_RE.sub(" ", _INLINE_CODE_RE.sub(" ", cleaned))


def _extract_repo_full_name(repo_info: Any) -> str:
    """Resolve lowercase ``owner/name`` from a GraphQL repository object, or ``""``."""
    if not isinstance(repo_info, dict):
        return ""
    name_with_owner = repo_info.get("nameWithOwner")
    if isinstance(name_with_owner, str):
        parts = [p.strip() for p in name_with_owner.strip().split("/")]
        return f"{parts[0]}/{parts[1]}".lower() if len(parts) == 2 and parts[0] and parts[1] else ""
    owner_info = repo_info.get("owner")
    owner_login = owner_info.get("login") if isinstance(owner_info, dict) else None
    rname = repo_info.get("name")
    if isinstance(owner_login, str) and owner_login.strip() and isinstance(rname, str) and rname.strip():
        return f"{owner_login.strip()}/{rname.strip()}".lower()
    return ""


def _url_matches_target_repo(raw_url: Any, target_repo: str) -> bool:
    """Return True iff ``raw_url`` is an http(s) github.com URL matching ``target_repo``."""
    norm_target = str(target_repo or "").strip().lower()
    if not norm_target or not isinstance(raw_url, str) or not raw_url.strip():
        return False
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme.lower() not in ("http", "https") or (parsed.hostname or "").lower() != "github.com":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    parts = [p for p in parsed.path.split("/") if p]
    return len(parts) >= 2 and f"{parts[0]}/{parts[1]}".lower() == norm_target


def _closing_ref_matches_repo(ref: Any, target_repo: str) -> Optional[int]:
    if not isinstance(ref, dict):
        return None
    has_repo, has_url = "repository" in ref, "url" in ref
    if not (has_repo or has_url):
        return None
    if has_repo and _extract_repo_full_name(ref.get("repository")) != target_repo:
        return None
    if has_url and not _url_matches_target_repo(ref.get("url"), target_repo):
        return None
    num = ref.get("number")
    return num if _is_positive_int(num) else None


def _parse_closing_issue_refs(refs: Any, repo_name: str) -> List[int]:
    """Parse same-repo closing issue numbers from GraphQL ``closingIssuesReferences`` (Fail-Closed)."""
    target_repo = str(repo_name or "").strip().lower()
    if not isinstance(refs, list) or not target_repo:
        return []
    result: List[int] = []
    for ref in refs:
        num = _closing_ref_matches_repo(ref, target_repo)
        if num is not None:
            _append_unique(result, num)
    return result


def _append_issue_tokens(clause: str, norm_target: str, found: List[int]) -> None:
    for ref_repo, raw_num in _ISSUE_TOKEN_RE.findall(clause):
        if ref_repo and (not norm_target or ref_repo.strip().lower() != norm_target):
            continue
        _append_unique(found, int(raw_num))


def _parse_text_issue_refs(text: str, target_repo: str) -> List[int]:
    """Canonical prose parser for same-repo issue URLs, keyword refs, related-issue lines, and table rows."""
    if not isinstance(text, str) or not text.strip():
        return []
    found: List[int] = []
    cleaned = _strip_markdown_non_prose(text)
    norm_target = str(target_repo or "").strip().lower()
    for url_match in _ISSUE_URL_RE.finditer(cleaned):
        if norm_target and _url_matches_target_repo(url_match.group(0), norm_target):
            _append_unique(found, int(url_match.group(2)))
    for pattern in (_ISSUE_KEYWORD_CLAUSE_RE, _RELATED_ISSUE_LINE_RE):
        for match in pattern.finditer(cleaned):
            _append_issue_tokens(match.group(1), norm_target, found)
    for row_match in _PER_ISSUE_TABLE_ROW_RE.finditer(cleaned):
        _append_unique(found, int(row_match.group(1)))
    return found


def extract_linked_issue_numbers(
    title: str = "", body: str = "", *,
    repo_name: str = "", closing_issue_refs: Any = None, pr_number: Optional[int] = None,
) -> List[int]:
    """Extract deduplicated same-repo issue numbers from GraphQL refs and PR title/body."""
    target_repo = str(repo_name or "").strip().lower()
    excluded = pr_number if _is_positive_int(pr_number) else None
    ordered: List[int] = []
    for num in _parse_closing_issue_refs(closing_issue_refs, target_repo):
        _append_unique(ordered, num, excluded=excluded)
    for chunk in (title or "", body or ""):
        for num in _parse_text_issue_refs(chunk, target_repo):
            _append_unique(ordered, num, excluded=excluded)
    return ordered


def extract_issue_numbers_from_text(
    text: str, *, exclude_pr: Optional[int] = None, repo_name: str = "",
) -> List[int]:
    """Canonical text-only wrapper delegating to ``extract_linked_issue_numbers``."""
    return extract_linked_issue_numbers("", text, repo_name=repo_name, pr_number=exclude_pr) if isinstance(text, str) else []


def _extract_enrichment_issue_fields(details: Dict[str, Any], repo_name: str, pr_number: int) -> Tuple[str, List[int]]:
    """Validate and extract PR body and same-repo closing issue numbers from enrichment payload."""
    raw_body = details.get("body")
    if raw_body is not None and not isinstance(raw_body, str):
        raise ValueError(f"Malformed body for PR #{pr_number}: expected string or null")
    return raw_body or "", _parse_closing_issue_refs(details.get("closingIssuesReferences"), repo_name)


def _invoke_issue_verifier_strict(
    verifier: Callable[[int], Any], issue_number: int, *, allow_bare_bool: bool = False,
) -> Tuple[bool, str]:
    """Invoke an issue verifier Fail-Closed: catch exceptions and require strict ``bool`` result."""
    try:
        res = verifier(issue_number)
    except Exception as exc:
        return False, f"verifier_error:{type(exc).__name__}"
    if isinstance(res, tuple) and len(res) == 2 and isinstance(res[0], bool):
        return (res[0] is True), (res[1] if isinstance(res[1], str) else str(res[1]))
    if allow_bare_bool and isinstance(res, bool):
        return (True, "ok") if res is True else (False, "issue_verification_failed")
    return False, "invalid_issue_verifier_result"


def _verify_issue_via_github_api(retry_fn: Callable[..., str], repo_name: str, issue_number: int, cache: Dict[int, Tuple[bool, str]]) -> Tuple[bool, str]:
    try:
        out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
    except RuntimeError as exc:
        return cache.setdefault(issue_number, (False, "not_found")) if _is_permanent_missing_issue_error(str(exc)) else (False, f"api_error:{type(exc).__name__}")
    except Exception as exc:
        return False, f"api_error:{type(exc).__name__}"
    try:
        payload = json.loads(out)
    except (TypeError, ValueError):
        return False, "malformed_api_response"
    if not isinstance(payload, dict):
        return False, "malformed_api_response"
    if "pull_request" in payload:
        return cache.setdefault(issue_number, (False, "is_pull_request"))
    num_val = payload.get("number")
    if not _is_positive_int(num_val) or num_val != issue_number:
        return cache.setdefault(issue_number, (False, "number_mismatch"))
    return cache.setdefault(issue_number, (True, "ok"))


def make_github_issue_verifier(gh: Any) -> Optional[Callable[[int], Tuple[bool, str]]]:
    """Build a memoized Fail-Closed GitHub issue verifier (exists and is not a PR)."""
    custom = getattr(gh, "verify_issue_exists", None)
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    repo_name = str(getattr(gh, "repo", "") or "").strip()
    if not callable(custom) and not (callable(retry_fn) and repo_name):
        return None
    cache: Dict[int, Tuple[bool, str]] = {}

    def _verify(issue_number: int) -> Tuple[bool, str]:
        if not _is_positive_int(issue_number):
            return False, "invalid_issue_number"
        if issue_number in cache:
            return cache[issue_number]
        if callable(custom):
            ok_flag, reason = _invoke_issue_verifier_strict(custom, issue_number, allow_bare_bool=True)
            if ok_flag is True or reason in _PERMANENT_NEGATIVE_ISSUE_REASONS:
                cache[issue_number] = (ok_flag, reason)
            return ok_flag, reason
        assert callable(retry_fn)
        return _verify_issue_via_github_api(retry_fn, repo_name, issue_number, cache)

    def _seed_verified_issues(entries: Mapping[int, Tuple[bool, str]]) -> int:
        seeded = 0
        for num, verdict in entries.items():
            if not _is_positive_int(num) or num in cache:
                continue
            if isinstance(verdict, tuple) and len(verdict) == 2 and isinstance(verdict[0], bool) and isinstance(verdict[1], str):
                if verdict[0] is True or verdict[1] in _PERMANENT_NEGATIVE_ISSUE_REASONS:
                    cache[num] = verdict
                    seeded += 1
        return seeded

    _verify.seed_verified_issues = _seed_verified_issues  # type: ignore[attr-defined]
    return _verify


def _collect_binding_candidates(pr_number: int, title: str, body: str, closing_issues: Optional[Sequence[int]], closing_issue_refs: Any, target_repo: str) -> Tuple[List[int], Optional[int], bool]:
    excluded = pr_number if _is_positive_int(pr_number) else None
    is_seq = isinstance(closing_issues, (list, tuple, set, frozenset)) or (isinstance(closing_issues, Sequence) and not isinstance(closing_issues, (str, bytes, bytearray)))
    candidates: List[int] = []
    closing_self_ref = False
    for num in (list(closing_issues) if is_seq else []) + _parse_closing_issue_refs(closing_issue_refs, target_repo):
        if _is_positive_int(num):
            if num == excluded:
                closing_self_ref = True
            else:
                _append_unique(candidates, num)
    for num in extract_linked_issue_numbers(title, body, repo_name=target_repo, pr_number=pr_number):
        _append_unique(candidates, num)
    return candidates, excluded, closing_self_ref


def _has_issue_exemption_label(labels: Any) -> bool:
    """Return True iff ``labels`` explicitly carries ``no-issue-required`` (symmetric with AMBA lifecycle gate)."""
    if not labels or isinstance(labels, (str, bytes, bytearray, dict)) or not isinstance(labels, Iterable):
        return False
    for entry in labels:
        if isinstance(entry, str):
            name = entry.strip().casefold()
        elif isinstance(entry, dict):
            raw_name = entry.get("name")
            name = raw_name.strip().casefold() if isinstance(raw_name, str) else ""
        else:
            continue
        if name == ISSUE_BINDING_EXEMPTION_LABEL:
            return True
    return False


def verify_pr_issue_binding(
    *, pr_number: int, title: str = "", body: str = "",
    closing_issues: Optional[Sequence[int]] = (), closing_issue_refs: Any = None,
    labels: Any = None,
    repo_name: str = "", issue_verifier: Optional[Callable[[int], Tuple[bool, str]]] = None,
) -> Tuple[bool, str]:
    """Fail-Closed hard gate: every PR must link >=1 valid same-repo Issue unless carrying ``no-issue-required``."""
    if _has_issue_exemption_label(labels):
        _LOGGER.info(
            "PR #%s exempted from same-repo issue binding via explicit label %r",
            pr_number,
            ISSUE_BINDING_EXEMPTION_LABEL,
        )
        return True, f"exempted_label:{ISSUE_BINDING_EXEMPTION_LABEL}"
    target_repo = str(repo_name or "").strip().lower()
    candidates, excluded, closing_self_ref = _collect_binding_candidates(pr_number, title, body, closing_issues, closing_issue_refs, target_repo)
    if not candidates:
        if excluded is not None and (closing_self_ref or excluded in extract_linked_issue_numbers(title, body, repo_name=target_repo)):
            return False, f"missing_linked_issue: PR #{excluded} cannot reference itself as an issue"
        return False, "missing_linked_issue: PR title/body must reference at least one same-repo issue"
    if issue_verifier is None:
        return False, "linked_issue_verifier_unavailable: cannot verify issue existence without GitHub API verifier"
    failures: List[str] = []
    for num in candidates:
        ok, detail = _invoke_issue_verifier_strict(issue_verifier, num)
        if ok is True:
            return True, f"linked_issue:#{num}"
        failures.append(f"#{num}({detail})")
    return False, "linked_issue_not_found_or_is_pr: " + ", ".join(failures)
