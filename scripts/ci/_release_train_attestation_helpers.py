"""Retroactive PR attestation parsing and owner-reject isolation guardrails."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_attestation_helpers", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_attestation_helpers", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import (
        extract_pr_label_names as _extract_pr_label_names,
        is_hex40,
        is_positive_int,
        owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state,
    )
    from scripts.ci.release_train_convergence import (
        HARD_NON_CONVERGEABLE_LABELS as _HARD_NON_CONVERGEABLE_LABELS,
    )
except ImportError:  # pragma: no cover
    from release_train_common import (  # type: ignore[no-redef]
        extract_pr_label_names as _extract_pr_label_names,
        is_hex40,
        is_positive_int,
        owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state,
    )
    from release_train_convergence import (  # type: ignore[no-redef]
        HARD_NON_CONVERGEABLE_LABELS as _HARD_NON_CONVERGEABLE_LABELS,
    )

_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_RETROACTIVE_ATTESTATION_MARKER_RE = re.compile(
    r"<!--\s*aimba-retroactive-attestation\b|aimba-retroactive-attestation\s*:",
    re.IGNORECASE,
)
_RETROACTIVE_ATTESTATION_RE = re.compile(
    r"<!--\s*aimba-retroactive-attestation\s*:\s*(\{.*?\})\s*-->",
    re.DOTALL,
)
_ALLOWED_ATTESTATION_KEYS = frozenset({"version", "attested_commits", "reason"})


def _parse_single_attestation_block(raw_json: str) -> Optional[List[str]]:
    try:
        data = json.loads(raw_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    keys = set(data.keys())
    if not ({"version", "attested_commits"} <= keys <= _ALLOWED_ATTESTATION_KEYS):
        return None
    if not is_positive_int(data.get("version")) or data.get("version") != 1:
        return None
    if "reason" in data and (not isinstance(data["reason"], str) or not data["reason"].strip()):
        return None
    commits = data.get("attested_commits")
    if not isinstance(commits, list) or not commits:
        return None
    if any(not is_hex40(sha) for sha in commits):
        return None
    return commits


def parse_retroactive_attestation_commits(carrier: Any) -> frozenset[str]:
    """Parse strict 40-char lowercase hex commit SHAs from immutable commit-message attestation blocks.

    Fail-Closed: scans all ``aimba-retroactive-attestation`` declarations (including
    non-JSON, non-``{...}``, or truncated blocks) and returns an empty frozenset if
    any declaration in ``carrier`` is malformed, has unsupported keys/version, or
    contains a non-40-lowercase-hex SHA.
    """
    if not isinstance(carrier, str) or "aimba-retroactive-attestation" not in carrier.lower():
        return frozenset()
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", carrier))
    marker_matches = _RETROACTIVE_ATTESTATION_MARKER_RE.findall(cleaned)
    if not marker_matches:
        return frozenset()
    matches = _RETROACTIVE_ATTESTATION_RE.findall(cleaned)
    if len(matches) != len(marker_matches):
        return frozenset()
    attested: set[str] = set()
    for raw_json in matches:
        commits = _parse_single_attestation_block(raw_json)
        if commits is None:
            return frozenset()
        attested.update(commits)
    return frozenset(attested)


def _is_strict_git_ancestor(repo_dir: str, ancestor_sha: str, descendant_sha: str) -> bool:
    if ancestor_sha == descendant_sha:
        return False
    try:
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor_sha, descendant_sha],
            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0


def _read_git_commit_message(repo_dir: str, commit_sha: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "show", "-s", "--format=%B", commit_sha],
            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        print(
            f"WARNING: git show failed while reading commit message for {commit_sha[:12]}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[:200]
        print(
            f"WARNING: git show exited with rc={proc.returncode} for {commit_sha[:12]}: {detail}",
            file=sys.stderr,
        )
        return None
    return proc.stdout


def _is_retroactively_promoted(item: Mapping[str, Any]) -> bool:
    if item.get("attested_by_pr") is not None:
        return True
    verified_via = str(item.get("verified_via") or "")
    methods = {part.strip().lower() for part in verified_via.split("+") if part.strip()}
    return "retroactive_pr_attestation" in methods


def _collect_verified_attestors(
    verified: Sequence[Mapping[str, Any]],
    *,
    repo_dir: Optional[str] = None,
) -> List[Tuple[int, str, frozenset[str]]]:
    attestors: List[Tuple[int, str, frozenset[str]]] = []
    for item in verified:
        if _is_retroactively_promoted(item):
            continue
        pr_num = item.get("pr_number")
        meta = item.get("pr_meta")
        commit = item.get("commit")
        v_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if not (is_positive_int(pr_num) and isinstance(meta, Mapping) and is_hex40(v_sha)):
            continue
        merge_obj = meta.get("mergeCommit")
        merge_sha = str(merge_obj.get("oid") or "").strip().lower() if isinstance(merge_obj, Mapping) else ""
        if str(meta.get("state") or "").upper() != "MERGED" or not meta.get("mergedAt") or merge_sha != v_sha:
            continue
        raw_message = commit.get("message") if isinstance(commit, Mapping) else None
        if isinstance(raw_message, str) and raw_message.strip():
            commit_message: Optional[str] = raw_message
        elif repo_dir:
            commit_message = _read_git_commit_message(repo_dir, v_sha)
        else:
            commit_message = None
        attested = parse_retroactive_attestation_commits(commit_message)
        if attested:
            attestors.append((pr_num, v_sha, attested))
    return attestors


def _has_hard_non_convergeable_label(rec: Mapping[str, Any]) -> bool:
    meta = rec.get("pr_meta")
    label_names = _extract_pr_label_names(meta)
    if label_names is None:
        return True
    if any(name in _HARD_NON_CONVERGEABLE_LABELS for name in label_names):
        return True
    comment_state = _owner_reject_isolation_comment_state(meta)
    return comment_state is None or comment_state


def _match_verified_attestor(
    target_sha: str,
    attestors: Sequence[Tuple[int, str, frozenset[str]]],
    repo_dir: str,
) -> Optional[int]:
    if not is_hex40(target_sha):
        return None
    for pr_num, attest_sha, attested_set in attestors:
        if target_sha in attested_set and _is_strict_git_ancestor(repo_dir, target_sha, attest_sha):
            return pr_num
    return None


def _promote_attested_blocked_records(
    blocked_attestors: Sequence[Dict[str, Any]],
    attestors: Sequence[Tuple[int, str, frozenset[str]]],
    *,
    repo_dir: str,
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
) -> List[Dict[str, Any]]:
    """Promote blocked/ejected commits explicitly converged by a later verified PR attestation."""
    if not (blocked_attestors and attestors):
        return []
    promoted: List[Dict[str, Any]] = []
    for rec in blocked_attestors:
        if rec.get("metadata_validation_error") or rec.get("structural_skip"):
            continue
        if _has_hard_non_convergeable_label(rec):
            continue
        commit = rec.get("commit")
        b_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        matched_pr = _match_verified_attestor(b_sha, attestors, repo_dir)
        if matched_pr is None:
            continue
        upgraded = dict(rec)
        prior_reason = upgraded.pop("reason", None)
        if prior_reason is not None:
            upgraded["prior_reason"] = prior_reason
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded["attested_by_pr"] = matched_pr
        promoted.append(upgraded)
    return promoted


def apply_retroactive_pr_attestations(
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_dir: Optional[str],
    commit_order: Mapping[str, int],
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
    blocked_attestors: Sequence[Dict[str, Any]] = (),
    extra_attestor_verified: Sequence[Mapping[str, Any]] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Promote unverified historical commits covered by a later verified merged PR attestation."""
    has_attestors = bool(verified or extra_attestor_verified)
    if not (repo_dir and ((unverified and (has_attestors or blocked_attestors)) or (blocked_attestors and has_attestors))):
        return list(verified), list(unverified)
    ejected_attestors = _collect_verified_attestors(blocked_attestors, repo_dir=repo_dir) if blocked_attestors else []
    attestors = (
        _collect_verified_attestors((*verified, *extra_attestor_verified), repo_dir=repo_dir)
        if has_attestors
        else []
    )
    if not attestors and not ejected_attestors:
        return list(verified), list(unverified)
    verified_shas = {
        sha for rec in verified if isinstance(rec.get("commit"), Mapping)
        and (sha := str(rec["commit"].get("sha") or "").strip().lower())
    }
    pending_blocked = [
        rec for rec in blocked_attestors
        if not (isinstance(rec.get("commit"), Mapping) and str(rec["commit"].get("sha") or "").strip().lower() in verified_shas)
    ]
    promoted: List[Dict[str, Any]] = _promote_attested_blocked_records(
        pending_blocked, attestors, repo_dir=repo_dir, append_verified_via_fn=append_verified_via_fn,
    )
    remaining: List[Dict[str, Any]] = []
    for rec in unverified:
        if rec.get("metadata_validation_error") or rec.get("structural_skip"):
            # Structural skips (zero-diff bridge parents) are accounting rows only; an attestation
            # can never promote them into the verified ledger.
            remaining.append(rec)
            continue
        if rec.get("pr_number") is None and rec.get("confirmed_bare_commit") is not True:
            remaining.append(rec)
            continue
        commit = rec.get("commit")
        u_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if rec.get("pr_number") is None and ejected_attestors and is_hex40(u_sha):
            ejected_by = _match_verified_attestor(u_sha, ejected_attestors, repo_dir)
            if ejected_by is not None:
                print(
                    f"INFO: skipping bare commit {u_sha[:12]} retroactively attested by blocked/ejected PR #{ejected_by}",
                    file=sys.stderr,
                )
                continue
        matched_pr = _match_verified_attestor(u_sha, attestors, repo_dir)
        if matched_pr is None:
            remaining.append(rec)
            continue
        upgraded = dict(rec)
        prior_reason = upgraded.pop("reason", None)
        if prior_reason is not None:
            upgraded["prior_reason"] = prior_reason
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded["attested_by_pr"] = matched_pr
        promoted.append(upgraded)
    if not promoted:
        return list(verified), remaining
    combined = list(verified) + promoted
    combined.sort(key=lambda item: commit_order.get(
        str((item.get("commit") or {}).get("sha") or "").strip().lower()
        if isinstance(item.get("commit"), Mapping) else "",
        len(commit_order),
    ))
    return combined, remaining


_SUPERSEDES_HTML_COMMIT_RE = re.compile(
    r"<!--\s*aimba-supersedes-commit:\s*([0-9a-fA-F,\s]+?)\s*-->",
    re.IGNORECASE,
)
_SUPERSEDES_TRAILER_COMMIT_RE = re.compile(
    r"(?im)^Aimba-Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$"
)


def parse_supersedes_commit_refs(carrier: Any) -> frozenset[str]:
    """Parse strict 40-char lowercase hex commit SHAs from immutable supersedes markers."""
    if not isinstance(carrier, str) or "aimba-supersedes-commit" not in carrier.lower():
        return frozenset()
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", carrier))
    refs: set[str] = set()
    for regex in (_SUPERSEDES_HTML_COMMIT_RE, _SUPERSEDES_TRAILER_COMMIT_RE):
        for raw_group in regex.findall(cleaned):
            for token in re.split(r"[,\s]+", raw_group.strip()):
                if not token:
                    continue
                if not is_hex40(token):
                    return frozenset()
                refs.add(token)
    return frozenset(refs)


def _extract_main_verified_commit_refs(message: Optional[str]) -> frozenset[str]:
    if not isinstance(message, str) or not message:
        return frozenset()
    return parse_retroactive_attestation_commits(message) | parse_supersedes_commit_refs(message)


def _compute_git_patch_id(repo_dir: str, commit_sha: str) -> Optional[str]:
    if not is_hex40(commit_sha):
        return None
    try:
        show_proc = subprocess.run(
            ["git", "show", "--no-color", commit_sha],
            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
        )
        if show_proc.returncode != 0 or not show_proc.stdout:
            return None
        pid_proc = subprocess.run(
            ["git", "patch-id", "--stable"],
            input=show_proc.stdout, cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if pid_proc.returncode != 0 or not pid_proc.stdout.strip():
        return None
    first = pid_proc.stdout.strip().splitlines()[0].split()
    return first[0].lower() if first and is_hex40(first[0].lower()) else None


def _find_main_commits_mentioning_sha(repo_dir: str, main_sha: str, target_sha: str) -> List[str]:
    if not (is_hex40(main_sha) and is_hex40(target_sha)):
        return []
    try:
        proc = subprocess.run(
            ["git", "log", "--format=%H", f"--grep={target_sha}", main_sha],
            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError):
        return []
    if proc.returncode != 0:
        return []
    return [line.strip().lower() for line in proc.stdout.splitlines() if is_hex40(line.strip().lower())]


def _matching_replayed_sources(
    u_sha: str,
    m_sha: str,
    repo_dir: str,
    replayed_pool: Sequence[str],
    patch_cache: Dict[str, Optional[str]],
) -> List[str]:
    if _is_strict_git_ancestor(repo_dir, u_sha, m_sha):
        return [m_sha]
    if not replayed_pool:
        return []
    if m_sha not in patch_cache:
        patch_cache[m_sha] = _compute_git_patch_id(repo_dir, m_sha)
    m_pid = patch_cache[m_sha]
    if not m_pid:
        return []
    matches: List[str] = []
    for s_sha in replayed_pool:
        if not _is_strict_git_ancestor(repo_dir, u_sha, s_sha):
            continue
        s_msg = _read_git_commit_message(repo_dir, s_sha)
        if u_sha not in _extract_main_verified_commit_refs(s_msg):
            continue
        if s_sha not in patch_cache:
            patch_cache[s_sha] = _compute_git_patch_id(repo_dir, s_sha)
        if patch_cache[s_sha] == m_pid:
            matches.append(s_sha)
    return matches


def _verify_promoted_source_pr(
    s_sha: str,
    repo_dir: str,
    audit_commit_fn: Callable[[Dict[str, Any]], List[Dict[str, Any]]],
) -> Optional[int]:
    msg = _read_git_commit_message(repo_dir, s_sha)
    subject = msg.splitlines()[0] if msg else ""
    verified_rows = audit_commit_fn({"sha": s_sha, "subject": subject, "message": msg or ""})
    for item in verified_rows:
        if _is_retroactively_promoted(item):
            continue
        pr_num = item.get("pr_number")
        meta = item.get("pr_meta")
        commit = item.get("commit")
        v_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if not (is_positive_int(pr_num) and isinstance(meta, Mapping) and v_sha == s_sha):
            continue
        merge_obj = meta.get("mergeCommit")
        merge_sha = str(merge_obj.get("oid") or "").strip().lower() if isinstance(merge_obj, Mapping) else ""
        if str(meta.get("state") or "").upper() == "MERGED" and meta.get("mergedAt") and merge_sha == s_sha:
            return pr_num
    return None


def skip_bare_commits_superseded_on_main(
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_dir: Optional[str],
    main_sha: Optional[str],
    already_replayed_shas: Sequence[str] | set[str] = (),
    audit_commit_fn: Optional[Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = None,
) -> List[Dict[str, Any]]:
    """Skip bare commits already superseded/attested by a verified PR promoted onto main.

    Fail-Closed: matches either a direct ancestor commit on ``main_sha`` or a
    ``patch-id --stable`` equivalent commit in ``already_replayed_shas`` whose
    immutable commit message explicitly declares the bare commit SHA via
    ``aimba-retroactive-attestation`` or ``Aimba-Supersedes-Commit`` and passes
    ``audit_commit_fn`` provenance verification.
    """
    norm_main = str(main_sha or "").strip().lower()
    if not (unverified and repo_dir and is_hex40(norm_main) and audit_commit_fn is not None):
        return list(unverified)
    replayed_pool = [
        sha for raw in already_replayed_shas
        if is_hex40(sha := str(raw or "").strip().lower())
    ]
    patch_cache: Dict[str, Optional[str]] = {}
    remaining: List[Dict[str, Any]] = []
    for rec in unverified:
        if rec.get("metadata_validation_error") or rec.get("structural_skip"):
            remaining.append(rec)
            continue
        if rec.get("pr_number") is not None or rec.get("confirmed_bare_commit") is not True:
            remaining.append(rec)
            continue
        commit = rec.get("commit")
        u_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if not is_hex40(u_sha):
            remaining.append(rec)
            continue
        matched: Optional[Tuple[int, str, str]] = None
        for m_sha in _find_main_commits_mentioning_sha(repo_dir, norm_main, u_sha):
            m_msg = _read_git_commit_message(repo_dir, m_sha)
            if u_sha not in _extract_main_verified_commit_refs(m_msg):
                continue
            for s_sha in _matching_replayed_sources(u_sha, m_sha, repo_dir, replayed_pool, patch_cache):
                pr_num = _verify_promoted_source_pr(s_sha, repo_dir, audit_commit_fn)
                if pr_num is not None:
                    matched = (pr_num, s_sha, m_sha)
                    break
            if matched is not None:
                break
        if matched is None:
            remaining.append(rec)
            continue
        pr_num, s_sha, m_sha = matched
        print(
            f"INFO: skipping bare commit {u_sha[:12]} already superseded/attested on main "
            f"by verified PR #{pr_num} ({s_sha[:12]} -> {m_sha[:12]})",
            file=sys.stderr,
        )
    return remaining
