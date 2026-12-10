"""Fail-closed verification for replayed and rebased integration evidence."""
from __future__ import annotations

import inspect
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

sys.modules.setdefault("release_train_integration_evidence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_integration_evidence", sys.modules[__name__])

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_common import extract_comment_body as _comment_body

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
    return review_verifier(comments, sha, **kwargs)


def verify_rebased_review_evidence(
    comments: Sequence[Any], head_sha: str, commit_sha: str, *,
    review_verifier: Callable[..., tuple[bool, str]],
    session_verifier: Callable[..., Any] | None,
    pr_number: int, repo: str, repo_dir: str,
    fetch_commit: Callable[[str], Any] | None = None,
    commit_timestamp: str | None = None,
) -> tuple[bool, str, str]:
    """Verify review provenance first, then prove the reviewed tree rebases exactly."""
    bodies = [_comment_body(item) for item in (comments or [])]
    try:
        ok, reason = _invoke_review_verifier(
            review_verifier, bodies, head_sha, session_verifier=session_verifier,
            pr_number=pr_number, repo=repo, integration_commit_sha=commit_sha,
            commit_timestamp=commit_timestamp,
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
                return True, str(reason), "head_sha"
            reason = "integrated commit tree does not match reviewed head tree"
    except Exception as exc:
        reason = f"head evidence verification error: {exc}"

    candidates: list[tuple[str, str]] = []
    ordered = sorted(
        enumerate(comments or []),
        key=lambda pair: (_comment_time(pair[1]), pair[0]),
        reverse=True,
    )
    for _, comment in ordered:
        body = _comment_body(comment)
        for match in _MARKER.finditer(body):
            try:
                marker = json.loads(match.group(1))
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(marker, dict):
                continue
            raw_sha = str(marker.get("head_sha") or "")
            seen_in_marker: set[str] = set()
            if _HEX40.fullmatch(raw_sha) or _HEX_PREFIX.fullmatch(raw_sha):
                candidates.append((match.group(0), raw_sha))
                seen_in_marker.add(raw_sha.lower())
            for ptr_key in ("tree_identical_rebase_from", "tree_identical_merge_from"):
                ptr_sha = marker.get(ptr_key)
                if (
                    isinstance(ptr_sha, str)
                    and _HEX40.fullmatch(ptr_sha)
                    and ptr_sha.lower() not in seen_in_marker
                ):
                    rebound = dict(marker)
                    rebound["head_sha"] = ptr_sha.lower()
                    candidates.append((
                        f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(rebound, ensure_ascii=False)} -->",
                        ptr_sha.lower(),
                    ))
                    seen_in_marker.add(ptr_sha.lower())

    head_lower = str(head_sha or "").lower()
    head_matched = bool(head_lower) and any(
        head_lower == raw_sha.lower() or head_lower.startswith(raw_sha.lower())
        for _, raw_sha in candidates
    )
    head_failure_reason = str(reason or "") if head_matched else ""

    for marker, raw_sha in candidates:
        ev_sha = _resolve_evidence_sha(raw_sha, repo_dir)
        if not ev_sha:
            reason = f"review evidence commit {raw_sha[:12]} is unavailable or ambiguous"
            continue
        try:
            valid, review_reason = _invoke_review_verifier(
                review_verifier, [marker], ev_sha, session_verifier=session_verifier,
                pr_number=pr_number, repo=repo, integration_commit_sha=commit_sha,
                commit_timestamp=commit_timestamp,
            )
        except Exception as exc:
            review_reason = f"review verification error: {exc}"
            valid = False
        if not valid:
            reason = review_reason
            continue

        try:
            reviewed = _ensure_commit(ev_sha, repo_dir, fetch_commit)
            integrated = _ensure_commit(commit_sha, repo_dir, fetch_commit)
            if not reviewed or not integrated:
                reason = "reviewed or integrated commit object is unavailable"
                continue
            if not _has_parent(reviewed, repo_dir):
                reason = "reviewed evidence commit has no parent commit"
                continue
            parent = _single_parent(integrated, repo_dir)
            if not parent:
                reason = "integrated commit is not a single-parent commit"
                continue
            if not _ensure_commit(parent, repo_dir, fetch_commit):
                reason = "integrated commit parent object is unavailable"
                continue
            base_result = _git(repo_dir, "merge-base", parent, reviewed)
            if base_result.returncode != 0:
                detail = (base_result.stderr or base_result.stdout).strip()
                reason = "reviewed and integrated histories have no merge base"
                if detail:
                    reason += f": {detail}"
                continue
            base = base_result.stdout.strip().lower()
            if not _HEX40.fullmatch(base):
                reason = "git merge-base returned an invalid base SHA"
                continue
            ensure_git_supports_merge_tree_base(repo_dir)
            merged_tree = _git(
                repo_dir, "merge-tree", "--write-tree",
                f"--merge-base={base}", parent, reviewed,
            )
            if merged_tree.returncode != 0:
                detail = (merged_tree.stderr or merged_tree.stdout).strip()
                reason = "rebase tree verification failed: merge-tree reported a conflict"
                if detail:
                    reason += f": {detail}"
                continue
            tree_lines = merged_tree.stdout.splitlines()
            if not tree_lines:
                reason = "rebase tree verification failed: merge-tree returned no tree SHA"
                continue
            tree = tree_lines[0].strip().lower()
            target = _git(repo_dir, "rev-parse", "--verify", f"{integrated}^{{tree}}")
            if target.returncode != 0:
                reason = "integrated commit tree object is unavailable"
                continue
            target_tree = target.stdout.strip().lower()
            if _HEX40.fullmatch(tree) and tree == target_tree:
                return True, "verified_via=rebase_tree_equivalence", "rebase_tree_equivalence"
            reason = (
                "rebase tree mismatch: reviewed changes do not reproduce "
                "the integrated commit tree"
            )
        except (OSError, subprocess.SubprocessError, ValueError):
            reason = "rebase tree verification failed due to a git execution error"
            continue
    final_reason = str(reason or "no valid review evidence")
    if head_failure_reason and head_failure_reason not in final_reason:
        final_reason = f"head_sha review failed: {head_failure_reason}; fallback failed: {final_reason}"
    return False, final_reason, ""
