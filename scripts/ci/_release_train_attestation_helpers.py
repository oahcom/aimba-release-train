"""Retroactive PR attestation parsing and owner-reject isolation guardrails."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_attestation_helpers", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_attestation_helpers", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import extract_pr_label_names as _extract_pr_label_names, is_hex40, is_positive_int, owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state
    from scripts.ci.release_train_convergence import HARD_NON_CONVERGEABLE_LABELS as _HARD_NON_CONVERGEABLE_LABELS
    from scripts.ci._release_train_combine_commit import parse_combine_with_commit_refs
except ImportError:  # pragma: no cover
    from release_train_common import extract_pr_label_names as _extract_pr_label_names, is_hex40, is_positive_int, owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state  # type: ignore[no-redef]
    from release_train_convergence import HARD_NON_CONVERGEABLE_LABELS as _HARD_NON_CONVERGEABLE_LABELS  # type: ignore[no-redef]
    from _release_train_combine_commit import parse_combine_with_commit_refs  # type: ignore[no-redef]

_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_RETROACTIVE_ATTESTATION_MARKER_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\b|aimba-retroactive-attestation\s*:", re.IGNORECASE)
_RETROACTIVE_ATTESTATION_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\s*:\s*(\{.*?\})\s*-->", re.DOTALL)
_ALLOWED_ATTESTATION_KEYS = frozenset({"version", "attested_commits", "reason"})
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def has_retroactive_attestation_marker(carrier: Any) -> bool:
    """Return True if carrier contains a non-code aimba-retroactive-attestation marker."""
    if not isinstance(carrier, str) or "aimba-retroactive-attestation" not in carrier.lower():
        return False
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", carrier))
    return _RETROACTIVE_ATTESTATION_MARKER_RE.search(cleaned) is not None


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
    """Parse strict 40-char lowercase hex SHAs from immutable attestation blocks (Fail-Closed)."""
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
        proc = subprocess.run(["git", "merge-base", "--is-ancestor", ancestor_sha, descendant_sha], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0


def _read_git_commit_message(repo_dir: str, commit_sha: str) -> Optional[str]:
    try:
        proc = subprocess.run(["git", "show", "-s", "--format=%B", commit_sha], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as exc:
        print(f"WARNING: git show failed while reading commit message for {commit_sha[:12]}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return None
    if proc.returncode != 0:
        print(f"WARNING: git show exited with rc={proc.returncode} for {commit_sha[:12]}: {(proc.stderr or proc.stdout or '').strip()[:200]}", file=sys.stderr)
        return None
    return proc.stdout


def _is_retroactively_promoted(item: Mapping[str, Any]) -> bool:
    return item.get("attested_by_pr") is not None or "retroactive_pr_attestation" in {p.strip().lower() for p in str(item.get("verified_via") or "").split("+") if p.strip()}


def _extract_verified_attestor_pr_body(item: Mapping[str, Any], merge_sha: str) -> str:
    """Return PR body only when cryptographically bound to verified review_evidence and head/merge SHAs."""
    meta = item.get("pr_meta")
    rev_ev = item.get("review_evidence")
    if not (isinstance(meta, Mapping) and isinstance(rev_ev, Mapping)):
        return ""
    if str(rev_ev.get("verified_via") or "").strip().lower() in ("retroactive_attestation", "retroactive_pr_attestation"):
        return ""
    raw_body = meta.get("body")
    digest = str(rev_ev.get("verified_pr_body_sha256") or "").strip().lower()
    if not isinstance(raw_body, str) or not raw_body or _HEX64_RE.fullmatch(digest) is None:
        return ""
    if hashlib.sha256(raw_body.encode("utf-8")).hexdigest().lower() != digest:
        return ""
    head_ref_oid = str(meta.get("headRefOid") or "").strip().lower()
    verified_head = str(rev_ev.get("verified_head_sha") or "").strip().lower()
    verified_for_head = str(rev_ev.get("verified_for_head_ref_oid") or "").strip().lower()
    if not (is_hex40(head_ref_oid) and is_hex40(verified_head)):
        return ""
    if verified_head != head_ref_oid and not (is_hex40(verified_for_head) and verified_for_head == head_ref_oid):
        return ""
    merge_obj = meta.get("mergeCommit")
    meta_merge_sha = str(merge_obj.get("oid") or "").strip().lower() if isinstance(merge_obj, Mapping) else ""
    return raw_body if is_hex40(meta_merge_sha) and meta_merge_sha == merge_sha else ""


def _resolve_attestor_commits(commit_message: Optional[str], verified_pr_body: str) -> frozenset[str]:
    """Resolve attested commits from commit message with fail-closed verified PR body fallback."""
    msg_has_marker = has_retroactive_attestation_marker(commit_message)
    msg_attested = parse_retroactive_attestation_commits(commit_message) if msg_has_marker else frozenset()
    if msg_has_marker and not msg_attested:
        return frozenset()
    body_has_marker = has_retroactive_attestation_marker(verified_pr_body)
    body_attested = parse_retroactive_attestation_commits(verified_pr_body) if body_has_marker else frozenset()
    if body_has_marker and not body_attested:
        return frozenset()
    if msg_attested and body_attested:
        return msg_attested if msg_attested == body_attested else frozenset()
    return msg_attested or body_attested


def _collect_verified_attestors(verified: Sequence[Mapping[str, Any]], *, repo_dir: Optional[str] = None) -> List[Tuple[int, str, frozenset[str]]]:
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
        verified_body = _extract_verified_attestor_pr_body(item, v_sha)
        attested = _resolve_attestor_commits(commit_message, verified_body)
        if attested:
            attestors.append((pr_num, v_sha, attested))
    return attestors


def _has_hard_non_convergeable_label(rec: Mapping[str, Any]) -> bool:
    meta = rec.get("pr_meta")
    labels = _extract_pr_label_names(meta)
    return labels is None or any(n in _HARD_NON_CONVERGEABLE_LABELS for n in labels) or (_owner_reject_isolation_comment_state(meta) is not False)


def _match_verified_attestor(target_sha: str, attestors: Sequence[Tuple[int, str, frozenset[str]]], repo_dir: str) -> Optional[int]:
    if not is_hex40(target_sha):
        return None
    for pr_num, attest_sha, attested_set in attestors:
        if target_sha in attested_set and _is_strict_git_ancestor(repo_dir, target_sha, attest_sha):
            return pr_num
    return None


def _promote_attested_blocked_records(blocked_attestors: Sequence[Dict[str, Any]], attestors: Sequence[Tuple[int, str, frozenset[str]]], *, repo_dir: str, append_verified_via_fn: Callable[[Dict[str, Any], str], None]) -> List[Dict[str, Any]]:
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


def apply_retroactive_pr_attestations(verified: Sequence[Dict[str, Any]], unverified: Sequence[Dict[str, Any]], *, repo_dir: Optional[str], commit_order: Mapping[str, int], append_verified_via_fn: Callable[[Dict[str, Any], str], None], blocked_attestors: Sequence[Dict[str, Any]] = (), extra_attestor_verified: Sequence[Mapping[str, Any]] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Promote unverified historical commits covered by a later verified merged PR attestation."""
    has_attestors = bool(verified or extra_attestor_verified)
    if not (repo_dir and ((unverified and (has_attestors or blocked_attestors)) or (blocked_attestors and has_attestors))):
        return list(verified), list(unverified)
    ejected_attestors = _collect_verified_attestors(blocked_attestors, repo_dir=repo_dir) if blocked_attestors else []
    attestors = _collect_verified_attestors((*verified, *extra_attestor_verified), repo_dir=repo_dir) if has_attestors else []
    if not attestors and not ejected_attestors:
        return list(verified), list(unverified)
    verified_shas = {sha for rec in verified if isinstance(rec.get("commit"), Mapping) and (sha := str(rec["commit"].get("sha") or "").strip().lower())}
    pending_blocked = [rec for rec in blocked_attestors if not (isinstance(rec.get("commit"), Mapping) and str(rec["commit"].get("sha") or "").strip().lower() in verified_shas)]
    promoted: List[Dict[str, Any]] = _promote_attested_blocked_records(pending_blocked, attestors, repo_dir=repo_dir, append_verified_via_fn=append_verified_via_fn)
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
                print(f"INFO: skipping bare commit {u_sha[:12]} retroactively attested by blocked/ejected PR #{ejected_by}", file=sys.stderr)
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
    combined.sort(key=lambda item: commit_order.get(str((item.get("commit") or {}).get("sha") or "").strip().lower() if isinstance(item.get("commit"), Mapping) else "", len(commit_order)))
    return combined, remaining


_SUPERSEDES_HTML_COMMIT_RE = re.compile(r"<!--\s*aimba-supersedes-commit:\s*([0-9a-fA-F,\s]+?)\s*-->", re.IGNORECASE)
_SUPERSEDES_TRAILER_COMMIT_RE = re.compile(r"(?im)^Aimba-Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$")


def parse_supersedes_commit_refs(carrier: Any) -> frozenset[str]:
    """Parse strict 40-char lowercase hex SHAs from immutable supersedes markers."""
    if not isinstance(carrier, str) or "aimba-supersedes-commit" not in carrier.lower():
        return frozenset()
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", carrier))
    tokens = [t for rx in (_SUPERSEDES_HTML_COMMIT_RE, _SUPERSEDES_TRAILER_COMMIT_RE) for g in rx.findall(cleaned) for t in re.split(r"[,\s]+", g.strip()) if t]
    return frozenset(tokens) if all(is_hex40(t) for t in tokens) else frozenset()


def _extract_main_verified_commit_refs(message: Optional[str]) -> frozenset[str]:
    return (
        parse_retroactive_attestation_commits(message)
        | parse_supersedes_commit_refs(message)
        | parse_combine_with_commit_refs(message)
    ) if isinstance(message, str) and message else frozenset()


def _compute_git_patch_id(repo_dir: str, commit_sha: str) -> Optional[str]:
    if not is_hex40(commit_sha):
        return None
    try:
        sp = subprocess.run(["git", "show", "--no-color", commit_sha], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
        if sp.returncode != 0 or not sp.stdout:
            return None
        pp = subprocess.run(["git", "patch-id", "--stable"], input=sp.stdout, cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return None
    first = pp.stdout.strip().splitlines()[0].split() if pp.returncode == 0 and pp.stdout.strip() else []
    return first[0].lower() if first and is_hex40(first[0].lower()) else None


def _find_main_commits_mentioning_sha(repo_dir: str, main_sha: str, target_sha: str) -> List[str]:
    if not (is_hex40(main_sha) and is_hex40(target_sha)):
        return []
    try:
        proc = subprocess.run(["git", "log", "--format=%H", f"--grep={target_sha}", main_sha], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return []
    return [ln.strip().lower() for ln in proc.stdout.splitlines() if is_hex40(ln.strip().lower())] if proc.returncode == 0 else []


def _matching_replayed_sources(u_sha: str, m_sha: str, repo_dir: str, replayed_pool: Sequence[str], patch_cache: Dict[str, Optional[str]]) -> List[str]:
    if _is_strict_git_ancestor(repo_dir, u_sha, m_sha):
        return [m_sha]
    if not replayed_pool:
        return []
    m_pid = patch_cache.setdefault(m_sha, _compute_git_patch_id(repo_dir, m_sha))
    if not m_pid:
        return []
    return [
        s_sha for s_sha in replayed_pool
        if _is_strict_git_ancestor(repo_dir, u_sha, s_sha)
        and u_sha in _extract_main_verified_commit_refs(_read_git_commit_message(repo_dir, s_sha))
        and patch_cache.setdefault(s_sha, _compute_git_patch_id(repo_dir, s_sha)) == m_pid
    ]


def _verify_promoted_source_pr(s_sha: str, repo_dir: str, audit_commit_fn: Callable[[Dict[str, Any]], List[Dict[str, Any]]]) -> Optional[int]:
    msg = _read_git_commit_message(repo_dir, s_sha) or ""
    for item in audit_commit_fn({"sha": s_sha, "subject": msg.splitlines()[0] if msg else "", "message": msg}):
        meta, commit, pr_num = item.get("pr_meta"), item.get("commit"), item.get("pr_number")
        v_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        merge_sha = str((meta.get("mergeCommit") or {}).get("oid") or "").strip().lower() if isinstance(meta, Mapping) and isinstance(meta.get("mergeCommit"), Mapping) else ""
        if not _is_retroactively_promoted(item) and is_positive_int(pr_num) and v_sha == s_sha and isinstance(meta, Mapping) and str(meta.get("state") or "").upper() == "MERGED" and meta.get("mergedAt") and merge_sha == s_sha:
            return pr_num
    return None


def skip_bare_commits_superseded_on_main(unverified: Sequence[Dict[str, Any]], *, repo_dir: Optional[str], main_sha: Optional[str], already_replayed_shas: Sequence[str] | set[str] = (), audit_commit_fn: Optional[Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = None) -> List[Dict[str, Any]]:
    """Fail-closed skip for bare commits superseded/attested by a verified PR on main."""
    norm_main = str(main_sha or "").strip().lower()
    if not (unverified and repo_dir and is_hex40(norm_main) and audit_commit_fn is not None):
        return list(unverified)
    replayed_pool = [sha for raw in already_replayed_shas if is_hex40(sha := str(raw or "").strip().lower())]
    patch_cache: Dict[str, Optional[str]] = {}
    remaining: List[Dict[str, Any]] = []
    for rec in unverified:
        commit = rec.get("commit")
        u_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if rec.get("metadata_validation_error") or rec.get("structural_skip") or rec.get("pr_number") is not None or rec.get("confirmed_bare_commit") is not True or not is_hex40(u_sha):
            remaining.append(rec)
            continue
        matched = next(
            ((pr, s_sha, m_sha) for m_sha in _find_main_commits_mentioning_sha(repo_dir, norm_main, u_sha) if u_sha in _extract_main_verified_commit_refs(_read_git_commit_message(repo_dir, m_sha)) for s_sha in _matching_replayed_sources(u_sha, m_sha, repo_dir, replayed_pool, patch_cache) if (pr := _verify_promoted_source_pr(s_sha, repo_dir, audit_commit_fn)) is not None),
            None,
        )
        if matched is None:
            remaining.append(rec)
            continue
        print(f"INFO: skipping bare commit {u_sha[:12]} already superseded/attested on main by verified PR #{matched[0]} ({matched[1][:12]} -> {matched[2][:12]})", file=sys.stderr)
    return remaining
