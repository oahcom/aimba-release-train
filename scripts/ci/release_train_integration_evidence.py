"""Fail-closed verification for replayed and rebased integration evidence."""
from __future__ import annotations

import inspect
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_integration_evidence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_integration_evidence", sys.modules[__name__])

from release_train_common import extract_comment_body as _comment_body
from release_train_evidence import evidence_sha_matches, format_review_evidence_marker, is_valid_evidence_sha, iter_review_evidence_markers

_HEX40 = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX_PREFIX = re.compile(r"^[0-9a-fA-F]{12,39}$")
_MARKER = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->", re.S)
_GIT_VERSION_RE = re.compile(r"\bgit\s+version\s+(\d+)\.(\d+)(?:\.(\d+))?")
MIN_GIT_VERSION_FOR_MERGE_TREE = (2, 40)


class UnsupportedGitVersionError(RuntimeError):
    """Raised Fail-Closed when git < 2.40 cannot run merge-tree --merge-base=."""



def _git(repo_dir: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=repo_dir, capture_output=True, text=True,
        check=False, timeout=60,
    )


def _parse_git_version(raw: str) -> tuple[int, int] | None:
    match = _GIT_VERSION_RE.search(str(raw or ""))
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def ensure_git_supports_merge_tree_base(repo_dir: str) -> tuple[int, int]:
    """Fail-Closed environment preflight requiring git >= 2.40 before merge-tree --merge-base=."""
    ver_proc = _git(repo_dir, "--version")
    raw = (ver_proc.stdout or ver_proc.stderr or "").strip()
    if ver_proc.returncode != 0:
        raise UnsupportedGitVersionError(
            "Fail-Closed environment error: unable to inspect git version "
            f"(requires git >= {MIN_GIT_VERSION_FOR_MERGE_TREE[0]}.{MIN_GIT_VERSION_FOR_MERGE_TREE[1]} "
            f"for git merge-tree --merge-base=): {raw or f'rc={ver_proc.returncode}'}"
        )
    parsed = _parse_git_version(raw)
    if parsed is None:
        raise UnsupportedGitVersionError(
            "Fail-Closed environment error: unparseable git version output "
            f"(requires git >= {MIN_GIT_VERSION_FOR_MERGE_TREE[0]}.{MIN_GIT_VERSION_FOR_MERGE_TREE[1]}): {raw!r}"
        )
    if parsed < MIN_GIT_VERSION_FOR_MERGE_TREE:
        raise UnsupportedGitVersionError(
            "Fail-Closed environment error: git >= "
            f"{MIN_GIT_VERSION_FOR_MERGE_TREE[0]}.{MIN_GIT_VERSION_FOR_MERGE_TREE[1]} "
            f"is required for git merge-tree --merge-base=, found {parsed[0]}.{parsed[1]} ({raw})"
        )
    return parsed


def _ensure_commit(
    sha: str, repo_dir: str, fetch_commit: Callable[[str], Any] | None,
) -> str | None:
    if not isinstance(sha, str) or not _HEX40.fullmatch(sha):
        return None
    resolved = _git(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}")
    if resolved.returncode != 0 and fetch_commit is not None:
        try:
            fetch_commit(sha)
        except Exception:
            return None
        resolved = _git(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}")
    elif resolved.returncode != 0:
        fetched = _git(repo_dir, "fetch", "--no-tags", "origin", "--", sha)
        if fetched.returncode == 0:
            resolved = _git(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}")
    if resolved.returncode != 0:
        return None
    value = resolved.stdout.strip().lower()
    return value if _HEX40.fullmatch(value) else None


def _single_parent(sha: str, repo_dir: str) -> str | None:
    result = _git(repo_dir, "rev-list", "--parents", "-n", "1", sha)
    if result.returncode != 0:
        return None
    fields = result.stdout.split()
    if len(fields) != 2 or not _HEX40.fullmatch(fields[0]) or not _HEX40.fullmatch(fields[1]):
        return None
    return fields[1].lower()


def _has_parent(sha: str, repo_dir: str) -> bool:
    result = _git(repo_dir, "rev-list", "--parents", "-n", "1", sha)
    if result.returncode != 0:
        return False
    fields = result.stdout.split()
    return len(fields) >= 2 and all(_HEX40.fullmatch(field) for field in fields)


def _patch_id(sha: str, repo_dir: str) -> str | None:
    diff = _git(repo_dir, "diff-tree", "-p", "--binary", "--no-commit-id", sha)
    if diff.returncode != 0 or not diff.stdout:
        return None
    patch = subprocess.run(
        ["git", "patch-id", "--verbatim"], cwd=repo_dir,
        input=diff.stdout, capture_output=True, text=True, check=False, timeout=60,
    )
    if patch.returncode != 0:
        return None
    fields = patch.stdout.split()
    if not fields or not _HEX40.fullmatch(fields[0]):
        return None
    return fields[0].lower()


def verify_replay_patch_id(
    commit_sha: str, merge_sha: str, pr_state: str, *,
    repo_dir: str, fetch_commit: Callable[[str], Any] | None = None,
) -> tuple[bool, str]:
    """Accept only identical stable patch IDs for merged, single-parent commits."""
    if str(pr_state or "").upper() != "MERGED":
        return False, "replay patch verification requires a merged PR and merge SHA"
    if not isinstance(commit_sha, str) or not isinstance(merge_sha, str):
        return False, "commit SHA or merge SHA is invalid"
    commit_clean = commit_sha
    merge_clean = merge_sha
    if not _HEX40.fullmatch(commit_clean) or not _HEX40.fullmatch(merge_clean):
        return False, "commit SHA or merge SHA is invalid"
    try:
        commit = _ensure_commit(commit_clean, repo_dir, fetch_commit)
        merge = _ensure_commit(merge_clean, repo_dir, fetch_commit)
        if not commit or not merge:
            return False, "commit object unavailable or invalid"
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return False, f"replay patch verification error: {exc}"
    if commit_clean.lower() == merge_clean.lower():
        return True, "verified_via=identical_commit"
    try:
        if not _single_parent(commit, repo_dir) or not _single_parent(merge, repo_dir):
            return False, "root or merge commits are not eligible for patch replay"
        left, right = _patch_id(commit, repo_dir), _patch_id(merge, repo_dir)
        if not left or not right or left != right:
            return False, "stable patch IDs are missing or unequal"
        return True, "verified_via=replay_patch_id"
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return False, f"replay patch verification error: {exc}"


def _comment_time(comment: Any) -> str:
    if isinstance(comment, Mapping):
        for key in ("createdAt", "created_at", "submittedAt", "updatedAt"):
            value = comment.get(key)
            if value:
                return str(value)
    return ""


def _resolve_evidence_sha(raw: str, repo_dir: str) -> str | None:
    if _HEX40.fullmatch(raw):
        return raw.lower()
    if not _HEX_PREFIX.fullmatch(raw):
        return None
    result = _git(repo_dir, "rev-parse", "--verify", f"{raw}^{{commit}}")
    if result.returncode != 0:
        return None
    value = result.stdout.strip().lower()
    return value if _HEX40.fullmatch(value) else None


def _collect_rebased_evidence_candidates(comments: Sequence[Any], head_sha: str) -> tuple[list[tuple[str, str]], bool]:
    cands: list[tuple[str, str]] = []
    ordered = sorted(enumerate(comments or []), key=lambda pair: (_comment_time(pair[1]), pair[0]), reverse=True)
    for _, comment in ordered:
        for raw, marker in iter_review_evidence_markers(_comment_body(comment), pattern=_MARKER):
            raw_sha = str(marker.get("head_sha") or "")
            seen: set[str] = set()
            if is_valid_evidence_sha(raw_sha):
                cands.append((raw, raw_sha))
                seen.add(raw_sha.lower())
            for k in ("tree_identical_rebase_from", "tree_identical_merge_from"):
                p = marker.get(k)
                if isinstance(p, str) and _HEX40.fullmatch(p) and p.lower() not in seen:
                    cands.append((format_review_evidence_marker({**marker, "head_sha": p.lower()}), p.lower()))
                    seen.add(p.lower())
    return cands, any(evidence_sha_matches(str(head_sha or ""), s, case_insensitive=True) for _, s in cands)


def _with_detail(prefix: str, proc: subprocess.CompletedProcess[str]) -> str:
    detail = (proc.stderr or proc.stdout).strip()
    return f"{prefix}: {detail}" if detail else prefix


def _invoke_review_verifier(
    review_verifier: Callable[..., tuple[bool, str]],
    comments: Sequence[str],
    sha: str,
    *,
    session_verifier: Callable[..., Any] | None,
    pr_number: int,
    repo: str,
    integration_commit_sha: str,
    commit_timestamp: str | None = None,
    verified_marker_out: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    kwargs: dict[str, Any] = {
        "session_verifier": session_verifier,
        "pr_number": pr_number,
        "repo": repo,
        "integration_commit_sha": integration_commit_sha,
    }
    if commit_timestamp is not None:
        try:
            params = inspect.signature(review_verifier).parameters
            accepts_ts = "commit_timestamp" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
        except (TypeError, ValueError):
            accepts_ts = False
        if accepts_ts:
            kwargs["commit_timestamp"] = commit_timestamp
    if verified_marker_out is not None:
        try:
            params = inspect.signature(review_verifier).parameters
            accepts_out = "verified_marker_out" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
        except (TypeError, ValueError):
            accepts_out = False
        if accepts_out:
            kwargs["verified_marker_out"] = verified_marker_out
    return review_verifier(comments, sha, **kwargs)


def _verify_rebased_candidate(
    marker: str,
    raw_sha: str,
    c_sha: str,
    rv: Callable[..., tuple[bool, str]],
    sv: Any,
    pr_num: int,
    repo: str,
    rdir: str,
    fc: Any,
    commit_timestamp: str | None = None,
    verified_marker_out: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    ev_sha = _resolve_evidence_sha(raw_sha, rdir)
    if not ev_sha:
        return False, f"review evidence commit {raw_sha[:12]} is unavailable or ambiguous"
    local_marker: dict[str, Any] = {}
    try:
        valid, rr = _invoke_review_verifier(
            rv, [marker], ev_sha, session_verifier=sv,
            pr_number=pr_num, repo=repo, integration_commit_sha=c_sha,
            commit_timestamp=commit_timestamp,
            verified_marker_out=local_marker,
        )
    except Exception as exc:
        return False, f"review verification error: {exc}"
    if not valid:
        return False, rr
    try:
        rev, itg = _ensure_commit(ev_sha, rdir, fc), _ensure_commit(c_sha, rdir, fc)
        if not rev or not itg:
            return False, "reviewed or integrated commit object is unavailable"
        if not _has_parent(rev, rdir):
            return False, "reviewed evidence commit has no parent commit"
        parent = _single_parent(itg, rdir)
        if not parent:
            return False, "integrated commit is not a single-parent commit"
        if not _ensure_commit(parent, rdir, fc):
            return False, "integrated commit parent object is unavailable"
        br = _git(rdir, "merge-base", parent, rev)
        if br.returncode != 0:
            return False, _with_detail("reviewed and integrated histories have no merge base", br)
        base = br.stdout.strip().lower()
        if not _HEX40.fullmatch(base):
            return False, "git merge-base returned an invalid base SHA"
        ensure_git_supports_merge_tree_base(rdir)
        mt = _git(rdir, "merge-tree", "--write-tree", f"--merge-base={base}", parent, rev)
        if mt.returncode != 0:
            return False, _with_detail("rebase tree verification failed: merge-tree reported a conflict", mt)
        tl = mt.stdout.splitlines()
        if not tl:
            return False, "rebase tree verification failed: merge-tree returned no tree SHA"
        target = _git(rdir, "rev-parse", "--verify", f"{itg}^{{tree}}")
        if target.returncode != 0:
            return False, "integrated commit tree object is unavailable"
        tree = tl[0].strip().lower()
        if _HEX40.fullmatch(tree) and tree == target.stdout.strip().lower():
            if verified_marker_out is not None:
                if not local_marker:
                    for _, parsed in iter_review_evidence_markers(marker, pattern=_MARKER):
                        local_marker.update(parsed)
                        break
                verified_marker_out.clear()
                verified_marker_out.update(local_marker)
            return True, "verified_via=rebase_tree_equivalence"
        return False, "rebase tree mismatch: reviewed changes do not reproduce the integrated commit tree"
    except (OSError, subprocess.SubprocessError, ValueError):
        return False, "rebase tree verification failed due to a git execution error"


def verify_rebased_review_evidence(
    comments: Sequence[Any], head_sha: str, commit_sha: str, *,
    review_verifier: Callable[..., tuple[bool, str]],
    session_verifier: Callable[..., Any] | None,
    pr_number: int, repo: str, repo_dir: str,
    fetch_commit: Callable[[str], Any] | None = None,
    commit_timestamp: str | None = None,
    verified_marker_out: dict[str, Any] | None = None,
) -> tuple[bool, str, str]:
    """Verify review provenance first, then prove the reviewed tree rebases exactly."""
    bodies = [_comment_body(item) for item in (comments or [])]
    local_marker: dict[str, Any] = {}
    try:
        ok, reason = _invoke_review_verifier(
            review_verifier, bodies, head_sha, session_verifier=session_verifier,
            pr_number=pr_number, repo=repo, integration_commit_sha=commit_sha,
            commit_timestamp=commit_timestamp,
            verified_marker_out=local_marker,
        )
        if ok:
            reviewed = _ensure_commit(head_sha, repo_dir, fetch_commit)
            integrated = _ensure_commit(commit_sha, repo_dir, fetch_commit)
            if not reviewed or not integrated:
                return False, "reviewed head or integrated commit object is unavailable", ""
            reviewed_tree = _git(repo_dir, "rev-parse", "--verify", f"{reviewed}^{{tree}}")
            integrated_tree = _git(repo_dir, "rev-parse", "--verify", f"{integrated}^{{tree}}")
            if reviewed_tree.returncode != 0 or integrated_tree.returncode != 0:
                return False, "reviewed head or integrated commit tree is unavailable", ""
            reviewed_tree_sha = reviewed_tree.stdout.strip().lower()
            integrated_tree_sha = integrated_tree.stdout.strip().lower()
            if not _HEX40.fullmatch(reviewed_tree_sha) or not _HEX40.fullmatch(integrated_tree_sha):
                return False, "reviewed head or integrated commit tree SHA is invalid", ""
            if reviewed_tree_sha == integrated_tree_sha:
                if verified_marker_out is not None:
                    verified_marker_out.clear()
                    verified_marker_out.update(local_marker)
                return True, str(reason), "head_sha"
            reason = "integrated commit tree does not match reviewed head tree"
    except Exception as exc:
        reason = f"head evidence verification error: {exc}"

    candidates, head_matched = _collect_rebased_evidence_candidates(comments, head_sha)
    head_failure_reason = str(reason or "") if head_matched else ""

    for marker, raw_sha in candidates:
        rebased_marker: dict[str, Any] = {}
        ok_rebase, rebase_reason = _verify_rebased_candidate(
            marker, raw_sha, commit_sha, review_verifier, session_verifier,
            pr_number, repo, repo_dir, fetch_commit, commit_timestamp=commit_timestamp,
            verified_marker_out=rebased_marker,
        )
        if ok_rebase:
            if verified_marker_out is not None:
                verified_marker_out.clear()
                verified_marker_out.update(rebased_marker)
            return True, rebase_reason, "rebase_tree_equivalence"
        reason = rebase_reason
    final_reason = str(reason or "no valid review evidence")
    if head_failure_reason and head_failure_reason not in final_reason:
        final_reason = f"head_sha review failed: {head_failure_reason}; fallback failed: {final_reason}"
    return False, final_reason, ""
