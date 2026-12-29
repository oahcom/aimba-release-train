#!/usr/bin/env python3
"""Fail-closed PR base branch guard for multi-repo release trains (`daily_batch_ff` & `single_pr_squash`)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

try:
    from markdown_strip import parse_iso_calendar_date, strip_markdown_blocks
except ModuleNotFoundError:
    from scripts.reusable.markdown_strip import parse_iso_calendar_date, strip_markdown_blocks

REF_PREFIX = "refs/heads/release/"
DATE_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
HOTFIX_RE = re.compile(r"^hotfix/(\d{4}-\d{2}-\d{2})(?:-[a-z0-9._-]+)?$")
SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
CST_TZ = timezone(timedelta(hours=8))
CARRYOVER_LABEL = "allow-stale-release-carryover"
DEFAULT_BRANCH_ENV = "AIMBA_DEFAULT_BRANCH"
RELEASE_MODE_ENV = "AIMBA_RELEASE_MODE"
CARRYOVER_REASON_RE = re.compile(r"(?im)^[ \t]*STALE_RELEASE_CARRYOVER_REASON[ \t]*:[ \t]*(\S.*)$")
HTML_COMMENT_RE = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
CARRYOVER_PLACEHOLDERS = frozenset({"<reason>", "<原因>", "tbd", "todo", "n/a"})
_HTML_OR_INLINE_CODE_RE = re.compile(r"(<!--[\s\S]*?-->)|`[^`\n]*`")
_RETRO_MARKER_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\b|aimba-retroactive-attestation\s*:", re.IGNORECASE)
_RETRO_BLOCK_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\s*:\s*(\{.*?\})\s*-->", re.DOTALL | re.IGNORECASE)
_ALLOWED_ATTESTATION_KEYS = frozenset({"version", "attested_commits", "reason"})
_SUPERSEDES_HTML_RE = re.compile(r"<!--\s*aimba-supersedes-commit\b", re.IGNORECASE)
_SUPERSEDES_TRAILER_RE = re.compile(r"(?i)\bAimba-Supersedes-Commit\s*:")
_SAFE_GIT_FLAGS = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.pager=cat")
_ISSUE_TOKEN_PATTERN = (
    r"(?:\[\s*`?(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#\d+`?\s*\]\(\s*https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/\d+\s*\)"
    r"|[`*_]*(?:https?://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/\d+"
    r"|(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#\d+)[`*_]*)"
)
_ISSUE_CLAUSE_RE = re.compile(
    r"(?i)(?:\b(?:close[sd]?|fix(?:es|ed)?|resolve[sd]?|ref(?:s|erences?)?|part[\s-]+of|related[\s-]+to|tracks?|issues?)\b|(?:关联|关闭|修复|解决))"
    r"\s*[:=：]?\s*\(?\s*" + _ISSUE_TOKEN_PATTERN
    + r"(?:\s*\)?\s*(?:[,;/&+，、]\s*(?:\band\b|[和与及])?|(?:\band\b|[和与及])|[ \t]+)\s*\(?\s*" + _ISSUE_TOKEN_PATTERN + r")*\s*\)?"
)
_ISSUE_NUM_RE = re.compile(
    r"(?:https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/issues/(\d+)|(?:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+))?#(\d+))\b",
    re.IGNORECASE,
)


class MetadataError(Exception):
    """Invalid event metadata or remote Git response."""


def current_cst_date() -> date:
    return datetime.now(CST_TZ).date()


def resolve_default_branch(raw: str | None = None) -> str:
    branch = (os.environ.get(DEFAULT_BRANCH_ENV, "main") if raw is None else raw).strip()
    if not branch or branch.startswith("-") or ".." in branch or any(c.isspace() for c in branch):
        raise MetadataError(f"Invalid {DEFAULT_BRANCH_ENV}: {branch!r}")
    return branch


def resolve_release_mode(raw: str | None = None) -> str:
    mode = (os.environ.get(RELEASE_MODE_ENV, "daily_batch_ff") if raw is None else raw).strip().lower()
    if mode not in {"daily_batch_ff", "single_pr_squash"}:
        raise MetadataError(f"Invalid {RELEASE_MODE_ENV}: {mode!r}")
    return mode


def _load_event(path: str) -> dict[str, Any]:
    try:
        event = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise MetadataError(f"Cannot read event JSON: {exc}") from exc
    if not isinstance(event, dict) or not isinstance(event.get("pull_request"), dict):
        raise MetadataError("Event must be a JSON object with pull_request")
    return event["pull_request"]


def _req_repo_name(value: Any, field: str) -> str:
    name = value.get("full_name") if isinstance(value, dict) else None
    if not isinstance(name, str) or not name.strip() or name != name.strip():
        raise MetadataError(f"Invalid pull_request.{field}.repo.full_name")
    return name


def _event_sha(ref_obj: dict[str, Any], field: str) -> str | None:
    raw = ref_obj.get("sha")
    if raw is None:
        return None
    if not isinstance(raw, str) or not SHA_RE.fullmatch(raw):
        raise MetadataError(f"Invalid pull_request.{field}.sha")
    return raw


def _event_labels(pr: dict[str, Any]) -> list[str]:
    labels = pr.get("labels")
    if not isinstance(labels, list):
        raise MetadataError("Invalid pull_request.labels")
    names: list[str] = []
    for label in labels:
        if not isinstance(label, dict) or not isinstance(label.get("name"), str):
            raise MetadataError("Invalid pull request label metadata")
        names.append(label["name"].strip().casefold())
    return names


def parse_event(path: str) -> dict[str, Any]:
    """Load and validate a GitHub pull_request event payload."""
    pr = _load_event(path)
    number = pr.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise MetadataError("Invalid pull request number")
    base, head = pr.get("base"), pr.get("head")
    if not isinstance(base, dict) or not isinstance(head, dict):
        raise MetadataError("Invalid pull_request.base or pull_request.head")
    base_ref, head_ref = base.get("ref"), head.get("ref")
    if not isinstance(base_ref, str) or not base_ref or base_ref != base_ref.strip():
        raise MetadataError("Invalid pull_request.base.ref")
    if not isinstance(head_ref, str) or not head_ref or head_ref != head_ref.strip():
        raise MetadataError("Invalid pull_request.head.ref")
    title = "" if pr.get("title") is None else pr.get("title")
    body = "" if pr.get("body") is None else pr.get("body")
    if not isinstance(title, str) or not isinstance(body, str):
        raise MetadataError("Invalid pull_request.title or body")
    base_repo = _req_repo_name(base.get("repo"), "base")
    head_repo = _req_repo_name(head.get("repo"), "head")
    return {
        "number": number,
        "base_ref": base_ref,
        "head_ref": head_ref,
        "base_sha": _event_sha(base, "base"),
        "head_sha": _event_sha(head, "head"),
        "base_repo": base_repo.casefold(),
        "labels": _event_labels(pr),
        "title": title,
        "body": body,
        "is_same_repo": head_repo.casefold() == base_repo.casefold(),
    }


def valid_release_branch(ref: str) -> date | None:
    match = DATE_RE.fullmatch(ref)
    return parse_iso_calendar_date(match.group(1)) if match else None


def valid_hotfix_branch(ref: str) -> date | None:
    match = HOTFIX_RE.fullmatch(ref)
    return parse_iso_calendar_date(match.group(1)) if match else None


def _run_git(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *_SAFE_GIT_FLAGS, *args], check=check, capture_output=True, text=True, timeout=20)


def _has_commit(sha: str) -> bool:
    return _run_git(["cat-file", "-e", f"{sha}^{{commit}}"], check=False).returncode == 0


def parse_remote_refs_with_shas(output: str) -> list[tuple[date, str, str]]:
    releases: list[tuple[date, str, str]] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 2 or not SHA_RE.fullmatch(fields[0]) or not fields[1].startswith(REF_PREFIX):
            raise MetadataError(f"Malformed git ref response: {line!r}")
        branch = fields[1][len("refs/heads/"):]
        parsed = valid_release_branch(branch)
        if parsed is not None:
            releases.append((parsed, branch, fields[0]))
    return sorted(releases, key=lambda item: item[0], reverse=True)


def discover_remote_releases(today: date | None = None) -> tuple[str | None, str | None, list[tuple[date, str, str]]]:
    result = _run_git(["ls-remote", "--heads", "origin", "refs/heads/release/*"])
    today_cst = today if today is not None else current_cst_date()
    all_releases = parse_remote_refs_with_shas(result.stdout)
    eligible = [(d, b) for d, b, _ in all_releases if d <= today_cst]
    if not eligible:
        return None, "No valid active release could be verified from remote refs.", all_releases
    active_date, active_ref = eligible[0]
    if today_cst - active_date > timedelta(days=1):
        return None, f"Active release expired: {active_ref} is {(today_cst - active_date).days} CST days old (max 1).", all_releases
    return active_ref, None, all_releases


def _has_stale_carryover_exception(event: dict[str, Any]) -> bool:
    if CARRYOVER_LABEL in event["labels"]:
        return True
    body = event.get("body", "")
    if not isinstance(body, str) or not body:
        return False
    prose = "\n".join(strip_markdown_blocks(HTML_COMMENT_RE.sub("", body)))
    return any(
        (reason := m.group(1).strip()) and reason.casefold() not in CARRYOVER_PLACEHOLDERS
        for m in CARRYOVER_REASON_RE.finditer(prose)
    )


def _check_date_branch(number: int, ref: str, role: str, prefix: str, parser: Callable[[str], date | None], today: date) -> tuple[int, str] | None:
    if not ref.startswith(prefix):
        return None
    verb = "targets" if role == "base" else "uses"
    parsed = parser(ref)
    if parsed is None:
        return 1, f"PR #{number} {verb} invalid {prefix[:-1]} branch {ref!r}."
    if parsed > today:
        return 1, f"PR #{number} {verb} future {prefix[:-1]} branch {ref} (today CST is {today.isoformat()})."
    return None


def _release_base_result(number: int, base: str, active: str | None, problem: str | None) -> tuple[int, str] | None:
    if valid_release_branch(base) is None:
        return None
    if base == active:
        return 0, f"Allowed: PR base is the active release branch {active}."
    msg = f"PR #{number} targets stale release base {base!r}; active release is {active or 'unverified'}."
    if problem:
        msg += f"\nActive release status: {problem}"
    return 1, msg


def _release_promotion_result(event: dict[str, Any], active: str | None, today: date, problem: str | None, default_branch: str) -> tuple[int, str] | None:
    head = event["head_ref"]
    parsed = valid_release_branch(head)
    if parsed is None:
        return None
    number = event["number"]
    if not event["is_same_repo"]:
        return 1, f"PR #{number} attempts to promote fork release branch {head} into {default_branch}."
    if parsed == today and head != active:
        extra = f"\nActive release status: {problem}" if problem else ""
        return 1, f"PR #{number} promotes {head} into {default_branch}, but it is not the verified active release.{extra}"
    if head == active:
        return 0, f"Allowed: active release promotion PR ({head} -> {default_branch})."
    if _has_stale_carryover_exception(event):
        return 0, f"Allowed: stale release defect-carryover PR ({head} -> {default_branch}) with explicit declaration."
    return 1, f"PR #{number} attempts to merge non-active release branch {head} into {default_branch} (today CST is {today.isoformat()})."


def _discover_remote_branch_sha(default_branch: str) -> str:
    ref = f"refs/heads/{default_branch}"
    proc = _run_git(["ls-remote", "--heads", "origin", ref])
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != 1:
        raise MetadataError(f"Expected 1 remote {ref} entry, got {len(lines)}.")
    parts = lines[0].split()
    if len(parts) != 2 or parts[1] != ref or not SHA_RE.fullmatch(parts[0]):
        raise MetadataError(f"Malformed remote {ref} output: {lines[0]!r}")
    return parts[0].lower()


def _ensure_hotfix_objects(base_sha: str, head_sha: str, head_ref: str, default_branch: str, live_sha: str, release_tips: list[tuple[date, str, str]]) -> None:
    if _run_git(["rev-parse", "--is-shallow-repository"]).stdout.strip().lower() == "true":
        _run_git(["fetch", "--no-tags", "--unshallow", "origin"])
    for sha, fetch_ref in ((base_sha, f"refs/heads/{default_branch}"), (live_sha, f"refs/heads/{default_branch}"), (head_sha, f"refs/heads/{head_ref}")):
        if not _has_commit(sha):
            _run_git(["fetch", "--no-tags", "origin", fetch_ref])
            if not _has_commit(sha):
                raise MetadataError(f"Commit {sha} not found locally after fetching {fetch_ref}.")
    missing = [(rb, rs) for _, rb, rs in release_tips if not _has_commit(rs)]
    if missing:
        _run_git(["fetch", "--no-tags", "origin", "refs/heads/release/*:refs/remotes/origin/release/*"])
        for rb, rs in missing:
            if not _has_commit(rs):
                raise MetadataError(f"Release branch {rb} ({rs}) not found locally.")


def _check_hotfix_ancestry(number: int, head_ref: str, default_branch: str, live_sha: str, base_sha: str, head_sha: str) -> tuple[int, str] | None:
    for label, sha in ((f"remote {default_branch}", live_sha), ("base", base_sha)):
        proc = _run_git(["merge-base", "--is-ancestor", sha, head_sha], check=False)
        if proc.returncode == 1:
            return 1, f"PR #{number} hotfix {head_ref} is not based on latest {default_branch} ({label} {sha[:12]})."
        if proc.returncode != 0:
            raise MetadataError(f"git merge-base failed for {sha} and {head_sha}: {proc.stderr.strip()}")
    merges = [ln.strip() for ln in _run_git(["rev-list", "--merges", f"{live_sha}..{head_sha}"]).stdout.splitlines() if ln.strip()]
    if merges:
        return 1, f"PR #{number} hotfix {head_ref} contains merge commit(s) ({', '.join(s[:12] for s in merges[:5])})."
    return None


def verify_hotfix_lineage(
    number: int, head_ref: str, base_sha: str | None, head_sha: str | None,
    release_tips: list[tuple[date, str, str]], *, default_branch: str = "main",
) -> tuple[int, str] | None:
    if not base_sha or not head_sha:
        raise MetadataError(f"PR #{number} hotfix ({head_ref} -> {default_branch}) missing base/head SHA.")
    live_sha = _discover_remote_branch_sha(default_branch)
    _ensure_hotfix_objects(base_sha, head_sha, head_ref, default_branch, live_sha, release_tips)
    fail = _check_hotfix_ancestry(number, head_ref, default_branch, live_sha, base_sha, head_sha)
    if fail is not None:
        return fail
    for _, rel_branch, rel_sha in release_tips:
        mb_proc = _run_git(["merge-base", "--all", rel_sha, head_sha], check=False)
        if mb_proc.returncode == 1:
            continue
        if mb_proc.returncode != 0:
            raise MetadataError(f"git merge-base failed for {rel_branch}: {mb_proc.stderr.strip()}")
        for mb in (ln.strip() for ln in mb_proc.stdout.splitlines() if ln.strip()):
            anc = _run_git(["merge-base", "--is-ancestor", mb, live_sha], check=False)
            if anc.returncode == 1:
                return 1, f"PR #{number} hotfix {head_ref} includes unpromoted commit(s) from {rel_branch} (ancestor {mb[:12]})."
            if anc.returncode != 0:
                raise MetadataError(f"git merge-base --is-ancestor failed for {mb}: {anc.stderr.strip()}")
    return None


def _strip_markdown_prose(text: str) -> str:
    return _HTML_OR_INLINE_CODE_RE.sub(lambda m: m.group(1) or "", "\n".join(strip_markdown_blocks(text)))


def _load_json_no_dups(raw_json: str) -> Any:
    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k}")
            obj[k] = v
        return obj
    return json.loads(raw_json, object_pairs_hook=_pairs)


def _parse_attestation_commits_strict(text: str, *, strip_markdown: bool) -> tuple[bool, frozenset[str], str | None]:
    if not text or "aimba-retroactive-attestation" not in text.lower():
        return False, frozenset(), None
    target = _strip_markdown_prose(text) if strip_markdown else text
    hits = _RETRO_MARKER_RE.findall(target)
    if not hits:
        return False, frozenset(), None
    blocks = _RETRO_BLOCK_RE.findall(target)
    if len(blocks) != len(hits):
        return True, frozenset(), "malformed or unclosed aimba-retroactive-attestation block"
    commits: set[str] = set()
    for raw in blocks:
        err = _collect_attestation_block(raw, commits)
        if err is not None:
            return True, frozenset(), err
    return True, frozenset(commits), None


def _collect_attestation_block(raw: str, commits: set[str]) -> str | None:
    try:
        data = _load_json_no_dups(raw)
    except (ValueError, TypeError):
        return "invalid JSON in aimba-retroactive-attestation block"
    if not isinstance(data, dict) or not ({"version", "attested_commits"} <= set(data) <= _ALLOWED_ATTESTATION_KEYS):
        return "aimba-retroactive-attestation keys are invalid"
    if data.get("version") != 1 or isinstance(data.get("version"), bool):
        return "aimba-retroactive-attestation version must be 1"
    if "reason" in data and (not isinstance(data["reason"], str) or not data["reason"].strip()):
        return "aimba-retroactive-attestation reason must be non-empty string"
    raw_commits = data.get("attested_commits")
    if not isinstance(raw_commits, list) or not raw_commits or any(not isinstance(s, str) or not _HEX40_RE.fullmatch(s) for s in raw_commits):
        return "aimba-retroactive-attestation attested_commits must be non-empty 40-hex list"
    commits.update(raw_commits)
    return None


def _extract_linked_issues(sources: list[tuple[str, bool]], *, default_repo: str) -> set[tuple[str, int]]:
    issues: set[tuple[str, int]] = set()
    norm_default = default_repo.casefold().strip()
    for text, strip_md in sources:
        if not text:
            continue
        target = "\n".join(strip_markdown_blocks(text)) if strip_md else text
        for clause in _ISSUE_CLAUSE_RE.finditer(target):
            for m in _ISSUE_NUM_RE.finditer(clause.group(0)):
                repo = (m.group(1) if m.group(2) else (m.group(3) or norm_default)).casefold()
                num = m.group(2) or m.group(4)
                if num:
                    issues.add((repo or norm_default, int(num)))
    return issues


def _check_attestation_and_supersedes(
    event: dict[str, Any],
    *,
    commit_messages: list[str] | None,
    attested_commit_reader: Callable[[str], str | None] | None,
) -> tuple[int, str] | None:
    number = event["number"]
    title = event.get("title") if isinstance(event.get("title"), str) else ""
    body = event.get("body") if isinstance(event.get("body"), str) else ""
    msgs = list(commit_messages) if commit_messages is not None else []
    sources: list[tuple[str, str, bool]] = [("PR title", title, True), ("PR body", body, True), *((f"commit #{i + 1}", m, False) for i, m in enumerate(msgs))]
    for name, text, strip_md in sources:
        target = _strip_markdown_prose(text) if strip_md else text
        if text and "aimba-supersedes-commit" in text.lower() and (_SUPERSEDES_HTML_RE.search(target) or _SUPERSEDES_TRAILER_RE.search(target)):
            return 1, f"PR #{number} contains forbidden Aimba-Supersedes-Commit declaration in {name}."
    found_any, commits = False, set()
    for name, text, strip_md in sources:
        found, parsed, err = _parse_attestation_commits_strict(text, strip_markdown=strip_md)
        if err is not None:
            return 1, f"PR #{number} has invalid aimba-retroactive-attestation block in {name}: {err}."
        found_any = found_any or found
        commits.update(parsed)
    if not found_any or len(commits) <= 1:
        return None
    return _check_multi_attestation_single_issue(number, event.get("base_repo", ""), commits, [(title, True), (body, True), *((m, False) for m in msgs)], attested_commit_reader)


def _check_multi_attestation_single_issue(
    number: int, base_repo: str, commits: set[str], issue_sources: list[tuple[str, bool]],
    reader: Callable[[str], str | None] | None,
) -> tuple[int, str] | None:
    missing: list[str] = []
    for sha in sorted(commits):
        msg = reader(sha) if reader is not None else None
        if msg is None:
            missing.append(sha[:12])
        else:
            issue_sources.append((msg, False))
    if missing:
        return 1, f"PR #{number} attests {len(commits)} commits, but commit(s) {', '.join(missing)} could not be read locally."
    linked = sorted(_extract_linked_issues(issue_sources, default_repo=base_repo))
    if len(linked) == 1:
        return None
    return 1, f"PR #{number} bundles {len(commits)} retroactively attested commits across {len(linked)} linked issues (must be exactly 1)."


def _read_pr_commit_messages(base_sha: str | None, head_sha: str | None) -> list[str]:
    if not base_sha or not head_sha or not _has_commit(base_sha) or not _has_commit(head_sha):
        raise MetadataError("Cannot verify PR commits: missing or unavailable base/head SHA.")
    proc = _run_git(["log", "--format=%B%x1e", f"{base_sha}..{head_sha}"], check=False)
    if proc.returncode != 0:
        raise MetadataError(f"git log failed: {proc.stderr.strip()}")
    return [chunk.strip() for chunk in proc.stdout.split("\x1e") if chunk.strip()]


def _read_commit_message(sha: str) -> str | None:
    if not _has_commit(sha):
        return None
    proc = _run_git(["show", "-s", "--format=%B", sha], check=False)
    return proc.stdout if proc.returncode == 0 else None


def evaluate(
    event: dict[str, Any], active: str | None, today: date | None = None,
    active_problem: str | None = None, release_tips: list[tuple[date, str, str]] | None = None,
    lineage_checker: Callable[..., tuple[int, str] | None] | None = None,
    commit_messages: list[str] | None = None,
    attested_commit_reader: Callable[[str], str | None] | None = None,
    *,
    default_branch: str = "main",
    release_mode: str = "daily_batch_ff",
) -> tuple[int, str]:
    """Return (exit code, explanation) for either daily_batch_ff or single_pr_squash repositories."""
    today = today if today is not None else current_cst_date()
    number, base, head = event["number"], event["base_ref"], event["head_ref"]
    if release_mode == "single_pr_squash":
        if base.startswith("release/"):
            return 1, f"PR #{number} targets release/* branch {base!r}, not allowed in single_pr_squash mode."
        gov = _check_attestation_and_supersedes(event, commit_messages=commit_messages, attested_commit_reader=attested_commit_reader)
        if gov is not None:
            return gov
        return (0, f"Allowed: single_pr_squash PR targets {base!r}.") if base == default_branch else (0, f"Allowed: PR base is {base!r}, not {default_branch!r}.")
    for prefix, parser in (("release/", valid_release_branch), ("hotfix/", valid_hotfix_branch)):
        for role, ref in (("base", base), ("head", head)):
            bad = _check_date_branch(number, ref, role, prefix, parser, today)
            if bad is not None:
                return bad
    release_base = _release_base_result(number, base, active, active_problem)
    if release_base is not None:
        if release_base[0] != 0:
            return release_base
        gov = _check_attestation_and_supersedes(event, commit_messages=commit_messages, attested_commit_reader=attested_commit_reader)
        return gov if gov is not None else release_base
    if base != default_branch:
        return 0, f"Allowed: PR base is {base!r}, not {default_branch!r} or a release branch."
    promo = _release_promotion_result(event, active, today, active_problem, default_branch)
    if promo is not None:
        return promo
    if head.startswith("hotfix/"):
        if not event["is_same_repo"]:
            return 1, f"PR #{number} attempts to promote fork hotfix branch {head} into {default_branch}."
        checker = lineage_checker or (lambda n, h, bs, hs, rt: verify_hotfix_lineage(n, h, bs, hs, rt, default_branch=default_branch))
        fail = checker(number, head, event.get("base_sha"), event.get("head_sha"), release_tips or [])
        return fail if fail is not None else (0, f"Allowed: same-repo hotfix promotion PR ({head} -> {default_branch}).")
    if "allow-main-base" in event["labels"]:
        return 0, "Allowed: explicit allow-main-base label."
    return 1, f"PR #{number} targets {default_branch}, but active release is {active or 'unverified'} (add 'allow-main-base' for infra PRs)."


def write_summary(message: str) -> None:
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(message.rstrip() + "\n")


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1:
        print("Usage: check_pr_base_release_guard.py EVENT_JSON", file=sys.stderr)
        return 2
    try:
        event = parse_event(args[0])
        default_branch = resolve_default_branch()
        release_mode = resolve_release_mode()
        today_cst = current_cst_date()
        base_ref, head_ref = event["base_ref"], event["head_ref"]
        base_date = valid_release_branch(base_ref)
        active: str | None = None
        active_problem: str | None = None
        release_tips: list[tuple[date, str, str]] = []
        head_hotfix_bad = _check_date_branch(event["number"], head_ref, "head", "hotfix/", valid_hotfix_branch, today_cst) is not None
        if release_mode == "daily_batch_ff" and ((base_ref == default_branch and not head_hotfix_bad) or (base_date is not None and base_date <= today_cst)):
            active, active_problem, release_tips = discover_remote_releases(today=today_cst)
        check_commits = (
            (release_mode == "single_pr_squash" and base_ref == default_branch)
            or (release_mode == "daily_batch_ff" and base_date is not None and base_date <= today_cst and base_ref == active)
        )
        msgs = _read_pr_commit_messages(event.get("base_sha"), event.get("head_sha")) if check_commits else []
        code, message = evaluate(
            event, active, today=today_cst, active_problem=active_problem, release_tips=release_tips,
            commit_messages=msgs, attested_commit_reader=_read_commit_message if check_commits else None,
            default_branch=default_branch, release_mode=release_mode,
        )
        if code == 1:
            print(f"::error::{message.replace(chr(10), ' ')}", file=sys.stderr)
            print(message, file=sys.stderr)
            write_summary(f"## PR Base Release Guard: BLOCKED\n\n```\n{message}\n```\n")
        else:
            print(message)
            write_summary(f"## PR Base Release Guard: PASSED\n\n{message}\n")
        return code
    except (MetadataError, OSError, subprocess.SubprocessError, UnicodeError) as exc:
        msg = f"PR Base Release Guard infrastructure failure: {exc}"
        print(f"::error::{msg}", file=sys.stderr)
        try:
            write_summary(f"## PR Base Release Guard: INFRASTRUCTURE FAILURE\n\n{msg}\n")
        except OSError:
            pass
        return 2


if __name__ == "__main__":
    sys.exit(main())
