"""Explicit Aimba-Combine-With-Commit net-diff grouping, #4432 guard, and supersedes cutoff."""
from __future__ import annotations

import hashlib
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_release_train_combine_commit", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_combine_commit", sys.modules[__name__])

from release_train_common import is_hex40, is_positive_int
from release_train_issue_binding import (
    _extract_repo_full_name,
    extract_linked_issue_numbers,
)

# Cutoff protecting existing pre-cutoff commits on release/2026-12-21 while hard-rejecting
# new Aimba-Supersedes-Commit / `ours` silent drops after this timestamp.
DEFAULT_SUPERSEDES_CUTOFF_UTC = "2026-12-21T02:30:00Z"
SUPERSEDES_CUTOFF_ENV_VAR = "AIMBA_SUPERSEDES_CUTOFF_UTC"

# Bounded anti-mega-bundle limit for a single explicit combine-with-commit unit (A + B...).
MAX_COMBINE_UNIT_COMMITS = 6

_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_HTML_OR_INLINE_CODE_RE = re.compile(r"(<!--[\s\S]*?-->)|`[^`\n]*`")
_HEX40_RE = re.compile(r"[0-9a-f]{40}")

_COMBINE_HTML_RE = re.compile(
    r"<!--\s*aimba-combine-with-commit:\s*([0-9a-fA-F,\s]+?)\s*-->",
    re.IGNORECASE,
)
_COMBINE_HTML_OPEN_RE = re.compile(r"<!--\s*aimba-combine-with-commit\b", re.IGNORECASE)
_COMBINE_TRAILER_RE = re.compile(r"(?im)^Aimba-Combine-With-Commit:\s*([0-9a-fA-F,\s]+?)\s*$")
_COMBINE_MARKER_DETECT_RE = re.compile(
    r"(?:<!--\s*aimba-combine-with-commit\b|^Aimba-Combine-With-Commit:)",
    re.IGNORECASE | re.MULTILINE,
)

_SUPERSEDES_DETECT_RE = re.compile(
    r"(?:<!--\s*aimba-supersedes-commit\b|^(?:Aimba-)?Supersedes-Commit:)",
    re.IGNORECASE | re.MULTILINE,
)


def _strip_code(text: str) -> str:
    kept: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0
    for line in (text or "").splitlines():
        if fence_char is not None:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line):
                fence_char, fence_len = None, 0
            continue
        m = _FENCE_OPEN_RE.match(line)
        if m:
            fence_char, fence_len = m.group(1)[0], len(m.group(1))
            continue
        kept.append(line)
    return _HTML_OR_INLINE_CODE_RE.sub(lambda match: match.group(1) or " ", "\n".join(kept))


def has_combine_with_commit_marker(text: Any) -> bool:
    """Return True when prose outside code fences contains an Aimba-Combine-With-Commit marker."""
    if not isinstance(text, str) or "combine-with-commit" not in text.lower():
        return False
    return bool(_COMBINE_MARKER_DETECT_RE.search(_strip_code(text)))


def has_supersedes_commit_marker(text: Any) -> bool:
    """Return True when prose outside code fences contains an Aimba-Supersedes-Commit marker."""
    if not isinstance(text, str) or "supersedes-commit" not in text.lower():
        return False
    return bool(_SUPERSEDES_DETECT_RE.search(_strip_code(text)))


def parse_combine_with_commit_refs(carrier: Any) -> frozenset[str]:
    """Parse strict 40-char lowercase hex SHAs from Aimba-Combine-With-Commit markers."""
    if not isinstance(carrier, str) or "combine-with-commit" not in carrier.lower():
        return frozenset()
    cleaned = _strip_code(carrier)
    if _COMBINE_HTML_OPEN_RE.search(_COMBINE_HTML_RE.sub(" ", cleaned)):
        return frozenset()
    tokens = [
        t.lower()
        for rx in (_COMBINE_HTML_RE, _COMBINE_TRAILER_RE)
        for g in rx.findall(cleaned)
        for t in re.split(r"[,\s]+", g.strip())
        if t
    ]
    return frozenset(tokens) if (tokens and all(is_hex40(t) for t in tokens)) else frozenset()


def parse_utc_timestamp(raw: Any) -> datetime:
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    dt = datetime.fromisoformat(
        cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    )
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timezone offset is required")
    return dt.astimezone(timezone.utc)


def get_supersedes_cutoff_utc(cutoff_utc: Optional[str] = None) -> datetime:
    raw = (
        str(cutoff_utc).strip()
        if cutoff_utc is not None
        else (os.environ.get(SUPERSEDES_CUTOFF_ENV_VAR, "").strip() or DEFAULT_SUPERSEDES_CUTOFF_UTC)
    )
    return parse_utc_timestamp(raw)


def is_supersedes_disallowed(
    timestamp: Optional[str] = None,
    *,
    cutoff_utc: Optional[str] = None,
) -> Tuple[bool, str]:
    """Fail-Closed check: return (True, reason) when legacy supersedes is disallowed at timestamp."""
    try:
        cutoff_dt = get_supersedes_cutoff_utc(cutoff_utc)
    except ValueError as exc:
        return True, f"invalid supersedes cutoff configuration: {exc}"
    if timestamp is None:
        ts_dt = datetime.now(timezone.utc)
    else:
        try:
            ts_dt = parse_utc_timestamp(timestamp)
        except ValueError as exc:
            return True, f"invalid timestamp {timestamp!r} for supersedes cutoff evaluation: {exc}"
    if ts_dt >= cutoff_dt:
        return (
            True,
            f"Aimba-Supersedes-Commit / ours silent drop is disallowed at/after cutoff "
            f"{cutoff_dt.strftime('%Y-%m-%dT%H:%M:%SZ')} (got {ts_dt.strftime('%Y-%m-%dT%H:%M:%SZ')}); "
            "use Aimba-Combine-With-Commit instead",
        )
    return False, "ok"


def _extract_item_timestamp(item: Mapping[str, Any]) -> Tuple[Optional[str], bool]:
    """Return (timestamp_str_or_None, looks_like_real_pr_meta)."""
    pr_meta = item.get("pr_meta")
    looks_real = isinstance(pr_meta, Mapping) and (
        "state" in pr_meta or "mergedAt" in pr_meta or "createdAt" in pr_meta or "created_at" in pr_meta
    )
    if isinstance(pr_meta, Mapping):
        for key in ("mergedAt", "merged_at", "updatedAt", "updated_at", "createdAt", "created_at"):
            val = str(pr_meta.get(key) or "").strip()
            if val:
                return val, looks_real
    commit = item.get("commit")
    if isinstance(commit, Mapping):
        for key in ("committedDate", "date", "authoredDate"):
            val = str(commit.get(key) or "").strip()
            if val:
                return val, looks_real
    for key in ("mergedAt", "merged_at", "updatedAt", "updated_at", "createdAt", "created_at"):
        val = str(item.get(key) or "").strip()
        if val:
            return val, looks_real
    return None, looks_real


def is_item_supersedes_disallowed(
    item: Mapping[str, Any],
    *,
    cutoff_utc: Optional[str] = None,
) -> Tuple[bool, str]:
    """Return (True, reason) if a replay item's legacy supersedes claim is past the cutoff."""
    ts, looks_real = _extract_item_timestamp(item)
    if ts is None:
        if looks_real:
            return True, "missing PR/commit timestamp on real PR metadata (Fail-Closed for supersedes cutoff)"
        return False, "legacy-fixture-without-timestamp"
    return is_supersedes_disallowed(ts, cutoff_utc=cutoff_utc)


def validate_retroactive_attestation_scope(
    pr: Mapping[str, Any],
    expected_attested: Sequence[str] | frozenset[str],
    *,
    repo_name: str = "",
) -> Optional[str]:
    """Enforce #4432 hard guard: retroactive attestation PRs targeting release/* must satisfy
    (<= 1 attested commit) OR (== 1 linked issue), with NO label exemption backdoor."""
    attested_count = len(expected_attested)
    if attested_count <= 1:
        return None
    raw_refs = pr.get("closingIssuesReferences")
    closing_refs: Sequence[Mapping[str, Any]] = raw_refs if isinstance(raw_refs, list) else ()
    target_repo = str(repo_name or "").strip().lower()
    if not target_repo and isinstance(pr.get("baseRepository"), Mapping):
        target_repo = _extract_repo_full_name(pr.get("baseRepository")) or ""
    issues = extract_linked_issue_numbers(
        title=str(pr.get("title") or ""),
        body=str(pr.get("body") or ""),
        repo_name=target_repo,
        closing_issue_refs=closing_refs,
    )
    if len(issues) == 1:
        return None
    return (
        f"retroactive attestation scope violation (#4432): PR attests {attested_count} commits "
        f"with {len(issues)} linked issue(s); new retroactive attestation PRs targeting release/* "
        "must satisfy (<= 1 commit) or (== 1 linked issue) with no label exemption"
    )


def validate_auto_merge_combine_and_supersedes(
    pr: Mapping[str, Any],
    *,
    subject: str,
    pr_body: str,
    merge_body: str,
    expected_attested: frozenset[str],
    repo_name: str = "",
    cutoff_utc: Optional[str] = None,
) -> Optional[str]:
    """Validate #4432 retroactive attestation scope, post-cutoff supersedes ban, and combine marker integrity."""
    raw_ts = next((v for k in ("updatedAt", "updated_at", "mergedAt", "merged_at", "createdAt", "created_at") if (v := str(pr.get(k) or "").strip())), None)
    post_cutoff, cutoff_reason = is_supersedes_disallowed(raw_ts, cutoff_utc=cutoff_utc)
    if expected_attested:
        base_ref = str(pr.get("baseRefName") or pr.get("base_ref") or "").strip()
        if post_cutoff and (not base_ref or base_ref.startswith("release/")):
            scope_err = validate_retroactive_attestation_scope(
                pr, expected_attested, repo_name=repo_name,
            )
            if scope_err:
                return scope_err

    full_msg = f"{subject}\n\n{merge_body}"
    if (
        has_supersedes_commit_marker(subject)
        or has_supersedes_commit_marker(pr_body)
        or has_supersedes_commit_marker(merge_body)
    ):
        if post_cutoff:
            return f"[SUPERSEDES_CUTOFF_ABORT] {cutoff_reason}"

    if has_combine_with_commit_marker(subject):
        return "commit subject contains disallowed Aimba-Combine-With-Commit marker"
    has_combine = has_combine_with_commit_marker(pr_body)
    expected_combine = parse_combine_with_commit_refs(pr_body) if has_combine else frozenset()
    if has_combine and not expected_combine:
        return "PR body contains malformed/invalid Aimba-Combine-With-Commit marker (strict 40-char SHAs required)"
    if len(expected_combine) > MAX_COMBINE_UNIT_COMMITS - 1:
        return (
            f"Aimba-Combine-With-Commit declares {len(expected_combine)} target commit(s), "
            f"exceeding bounded limit of {MAX_COMBINE_UNIT_COMMITS - 1}"
        )
    actual_combine = parse_combine_with_commit_refs(full_msg)
    full_has_combine = has_combine_with_commit_marker(full_msg)
    if has_combine:
        if not actual_combine or actual_combine != expected_combine:
            return (
                "pre-merge %B (subject+body) Aimba-Combine-With-Commit mismatch or loss "
                f"(expected {len(expected_combine)} SHA(s), got {len(actual_combine)})"
            )
    elif full_has_combine or actual_combine:
        return "pre-merge %B (subject+body) contains unexpected Aimba-Combine-With-Commit marker"
    return None


def _item_sha(item: Any) -> str:
    if not isinstance(item, Mapping):
        return ""
    commit = item.get("commit")
    return str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""


def _extract_verified_pr_body(item: Mapping[str, Any], item_sha: str, evidence_matches_fn: Callable[..., bool]) -> str:
    pr_meta = item.get("pr_meta")
    review_evidence = item.get("review_evidence")
    if not (isinstance(pr_meta, Mapping) and isinstance(review_evidence, Mapping)):
        return ""
    body = str(pr_meta.get("body") or "")
    verified_digest = str(review_evidence.get("verified_pr_body_sha256") or "").strip().lower()
    if not body or not re.fullmatch(r"[0-9a-f]{64}", verified_digest):
        return ""
    if hashlib.sha256(body.encode("utf-8")).hexdigest().lower() != verified_digest:
        return ""
    if not evidence_matches_fn(item, item_sha, require_pr_meta=True):
        return ""
    return body


def extract_combine_with_commit_refs(
    item: Mapping[str, Any],
    *,
    has_verified_evidence_fn: Callable[[Mapping[str, Any], str], bool],
    evidence_matches_fn: Callable[..., bool],
) -> Tuple[str, ...]:
    """Return verified Aimba-Combine-With-Commit 40-char SHAs from non-retroactive review_evidence/body."""
    item_sha = _item_sha(item)
    if not is_hex40(item_sha) or not has_verified_evidence_fn(item, item_sha):
        return ()
    review_evidence = item.get("review_evidence")
    refs: List[str] = []
    raw_list = review_evidence.get("combine_with_commits") if isinstance(review_evidence, Mapping) else None
    if isinstance(raw_list, Sequence) and not isinstance(raw_list, (str, bytes, bytearray)):
        for entry in raw_list:
            tok = str(entry or "").strip().lower()
            if is_hex40(tok) and tok != item_sha:
                refs.append(tok)
    verified_body = _extract_verified_pr_body(item, item_sha, evidence_matches_fn)
    if verified_body:
        for tok in sorted(parse_combine_with_commit_refs(verified_body)):
            if tok != item_sha:
                refs.append(tok)
    return tuple(dict.fromkeys(refs))


def _first_oid(proc: Any) -> Optional[str]:
    if getattr(proc, "returncode", 1) != 0:
        return None
    lines = [ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()]
    return lines[0] if lines else None


def _collect_upfront_combine_group(
    a_sha: str,
    later_items: Sequence[Mapping[str, Any]],
    folded_shas: set[str],
    *,
    has_verified_evidence_fn: Callable[[Mapping[str, Any], str], bool],
    evidence_matches_fn: Callable[..., bool],
) -> Tuple[List[Mapping[str, Any]], set[str], int]:
    later_pool = [
        cand for cand in later_items
        if (csha := _item_sha(cand)) and csha != a_sha and csha not in folded_shas
    ]
    combiners: List[Tuple[Mapping[str, Any], Tuple[str, ...]]] = []
    for cand in later_pool:
        refs = extract_combine_with_commit_refs(
            cand,
            has_verified_evidence_fn=has_verified_evidence_fn,
            evidence_matches_fn=evidence_matches_fn,
        )
        if a_sha in refs:
            combiners.append((cand, refs))
    if not combiners:
        return [], set(), 0
    declared_targets = {ref for _, refs in combiners for ref in refs}
    combiner_shas = {_item_sha(c) for c, _ in combiners}
    ordered_members: List[Mapping[str, Any]] = []
    seen_members = {a_sha}
    for cand in later_pool:
        csha = _item_sha(cand)
        if csha not in seen_members and (csha in declared_targets or csha in combiner_shas):
            ordered_members.append(cand)
            seen_members.add(csha)
    max_declared_span = max(len(refs) + 1 for _, refs in combiners)
    return ordered_members, declared_targets, max(1 + len(ordered_members), max_declared_span)


def _record_combined_members(
    item: Mapping[str, Any],
    all_items: Sequence[Mapping[str, Any]],
    replayed_sha: str,
    replayed: List[Dict[str, Any]],
    landed_shas: set[str],
    folded_shas: set[str],
    *,
    empty_cancel: bool = False,
) -> None:
    anchor_sha = _item_sha(item)
    for member in all_items:
        rec = dict(member)
        rec["replayed_sha"] = replayed_sha
        rec["combined_bundle_replay"] = True
        rec["combine_with_commit_replay"] = True
        if anchor_sha:
            rec["combined_bundle_anchor_sha"] = anchor_sha
        if empty_cancel:
            rec["combined_empty_cancel"] = True
        replayed.append(rec)
        msha = _item_sha(member)
        if msha:
            landed_shas.add(msha)
            if member is not item:
                folded_shas.add(msha)


def _eject_combine_group(
    item: Mapping[str, Any],
    ordered_members: Sequence[Mapping[str, Any]],
    reason: str,
    detail: str,
    ejected: List[Dict[str, Any]],
    folded_shas: set[str],
) -> None:
    for member in (item, *ordered_members):
        msha = _item_sha(member)
        if msha:
            ejected.append({
                "commit": msha,
                "pr_number": member.get("pr_number"),
                "reason": reason,
                "detail": detail,
            })
            if member is not item:
                folded_shas.add(msha)


def _compute_combined_final_tree(
    a_sha: str,
    ordered_members: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    build_combined_tree_fn: Callable[[str, str, Sequence[str], Callable[[Sequence[str]], Any]], Optional[str]],
) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    base_parent = _first_oid(run_git(["rev-parse", "--verify", f"{a_sha}^1"]))
    head_sha = _first_oid(run_git(["rev-parse", "--verify", "HEAD"]))
    head_tree = _first_oid(run_git(["rev-parse", "--verify", "HEAD^{tree}"]))
    if not (base_parent and head_sha and head_tree):
        return None, None, None, "combine_with_commit_git_error"
    member_shas = [_item_sha(m) for m in ordered_members]
    combined_tree = build_combined_tree_fn(base_parent, a_sha, member_shas, run_git)
    if not combined_tree:
        return None, None, None, "combine_with_commit_tree_conflict"
    combined_commit = _first_oid(
        run_git(["commit-tree", combined_tree, "-p", base_parent, "-m", "combine-net-diff"])
    )
    if not combined_commit:
        return None, None, None, "combine_with_commit_git_error"
    mt = run_git(["merge-tree", "--write-tree", f"--merge-base={base_parent}", head_sha, combined_commit])
    final_tree = _first_oid(mt)
    if not final_tree:
        return None, None, None, "combine_with_commit_head_conflict"
    return final_tree, head_sha, head_tree, None


def try_upfront_combine_with_commit_replay(
    item: Mapping[str, Any],
    items_to_replay: Sequence[Mapping[str, Any]],
    idx: int,
    run_git: Callable[[Sequence[str]], Any],
    replayed: List[Dict[str, Any]],
    ejected: List[Dict[str, Any]],
    landed_shas: set[str],
    folded_shas: set[str],
    *,
    has_verified_evidence_fn: Callable[[Mapping[str, Any], str], bool],
    evidence_matches_fn: Callable[..., bool],
    build_combined_tree_fn: Callable[[str, str, Sequence[str], Callable[[Sequence[str]], Any]], Optional[str]],
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    max_combine_commits: int = MAX_COMBINE_UNIT_COMMITS,
) -> bool:
    """Upfront grouping for explicit Aimba-Combine-With-Commit (A + B... -> net diff on HEAD).

    Trust anchor is placed on the declaring patch/revert B (full independent review + prompt-bound
    combine_with_commits), allowing legacy commit A without verified_pr_body_sha256 to be combined.
    Skips standalone cherry-pick of A. If final tree == HEAD tree (e.g. A + Revert(A)), cancels
    cleanly without creating any junk commit on HEAD.
    Returns True if item was handled (either combined/canceled or fail-closed ejected).
    """
    _ = external_later_items_fn
    a_sha = _item_sha(item)
    if not is_hex40(a_sha):
        return False
    ordered_members, declared_targets, unit_span = _collect_upfront_combine_group(
        a_sha, items_to_replay[idx + 1 :], folded_shas,
        has_verified_evidence_fn=has_verified_evidence_fn, evidence_matches_fn=evidence_matches_fn,
    )
    if not ordered_members:
        self_refs = extract_combine_with_commit_refs(
            item,
            has_verified_evidence_fn=has_verified_evidence_fn,
            evidence_matches_fn=evidence_matches_fn,
        )
        unlanded = sorted(ref for ref in self_refs if ref not in landed_shas)
        if unlanded:
            _eject_combine_group(
                item, (), "combine_with_commit_missing_target",
                f"standalone declaring commit missing target(s) from replay/landed set: {', '.join(t[:12] for t in unlanded)}",
                ejected, folded_shas,
            )
            return True
        return False
    present_shas = {a_sha} | {_item_sha(m) for m in ordered_members} | landed_shas
    missing_targets = sorted(declared_targets - present_shas)
    if missing_targets:
        _eject_combine_group(
            item, ordered_members, "combine_with_commit_missing_target",
            f"declared Aimba-Combine-With-Commit target(s) missing from replay window: {', '.join(t[:12] for t in missing_targets)}",
            ejected, folded_shas,
        )
        return True
    if unit_span > max_combine_commits:
        _eject_combine_group(
            item, ordered_members, "combine_with_commit_bundle_too_large",
            f"explicit combine unit size {unit_span} exceeds max_combine_commits={max_combine_commits}",
            ejected, folded_shas,
        )
        return True
    final_tree, head_sha, head_tree, err_reason = _compute_combined_final_tree(
        a_sha, ordered_members, run_git, build_combined_tree_fn,
    )
    if err_reason or not (final_tree and head_sha and head_tree):
        _eject_combine_group(
            item, ordered_members, err_reason or "combine_with_commit_git_error",
            "failed to compute combined net-diff tree; ejecting entire combine group fail-closed",
            ejected, folded_shas,
        )
        return True
    all_items = [item, *ordered_members]
    if final_tree == head_tree:
        _record_combined_members(item, all_items, head_sha, replayed, landed_shas, folded_shas, empty_cancel=True)
        return True
    pr_list = ", ".join(f"#{it.get('pr_number')}" for it in all_items if is_positive_int(it.get("pr_number")))
    sha_lines = "\n".join(f"(cherry picked from commit {_item_sha(it)})" for it in all_items)
    combine_lines = "\n".join(f"Aimba-Combine-With-Commit: {ref}" for ref in sorted(declared_targets))
    msg = f"feat(combine): combine net diff ({pr_list or a_sha[:12]})\n\n{combine_lines}\n{sha_lines}\n"
    new_commit = _first_oid(
        run_git([
            "-c", "user.name=aimba-release-train",
            "-c", "user.email=release-train@aimba.local",
            "commit-tree", final_tree, "-p", head_sha, "-m", msg,
        ])
    )
    if not new_commit or getattr(run_git(["reset", "--hard", new_commit]), "returncode", 1) != 0:
        _eject_combine_group(
            item, ordered_members, "combine_with_commit_git_error",
            "failed to commit or reset combined net-diff tree; ejecting entire combine group fail-closed",
            ejected, folded_shas,
        )
        return True
    _record_combined_members(item, all_items, new_commit, replayed, landed_shas, folded_shas)
    return True
def normalize_and_check_sup_comb(
    supersedes_commits: Sequence[str],
    combine_with_commits: Sequence[str],
    *,
    now_utc: Optional[str],
    supersedes_cutoff_utc: Optional[str],
) -> Tuple[Tuple[str, ...], Tuple[str, ...], Optional[str]]:
    sup_list = tuple(str(s).strip().lower() for s in (supersedes_commits or ()) if str(s).strip())
    comb_list = tuple(dict.fromkeys(str(s).strip().lower() for s in (combine_with_commits or ()) if str(s).strip()))
    if sup_list:
        disallowed, sup_reason = is_supersedes_disallowed(now_utc, cutoff_utc=supersedes_cutoff_utc)
        if disallowed:
            return (), (), f"supersedes_commits rejected: {sup_reason}"
    if comb_list:
        bad_comb = [c for c in comb_list if not _HEX40_RE.fullmatch(c)]
        if bad_comb:
            return (), (), f"combine_with_commits requires strict 40-char hex SHAs, got {bad_comb!r}"
        if len(comb_list) > MAX_COMBINE_UNIT_COMMITS - 1:
            return (), (), f"combine_with_commits count {len(comb_list)} exceeds bounded limit {MAX_COMBINE_UNIT_COMMITS - 1}"
    return sup_list, comb_list, None


def _replay_step_with_combine(
    item: Mapping[str, Any], items_to_replay: Sequence[Mapping[str, Any]], idx: int,
    run_git: Callable[[Sequence[str]], Any], replayed: List[Dict[str, Any]], ejected: List[Dict[str, Any]], *,
    replay_commit_into_fn: Callable[..., None], has_verified_evidence_fn: Callable[[Mapping[str, Any]], bool],
    evidence_matches_fn: Callable[[Mapping[str, Any]], bool], build_combined_tree_fn: Callable[..., Any],
    try_fold_bundle_fn: Callable[..., bool], convergence_ref: Optional[str], supersedes_credit: Dict[str, Any],
    landed_shas: set[str], folded_bundle_shas: set[str],
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]],
    pulled_superseders: List[Mapping[str, Any]], base_conflict_set: set[str], reconcile_merge_back: bool,
    replayed_ancestors: Optional[set[str]] = None,
) -> None:
    before_landed = set(landed_shas) if replayed_ancestors is not None else None
    if try_upfront_combine_with_commit_replay(
        item, items_to_replay, idx, run_git, replayed, ejected, landed_shas, folded_bundle_shas,
        has_verified_evidence_fn=has_verified_evidence_fn, evidence_matches_fn=evidence_matches_fn, build_combined_tree_fn=build_combined_tree_fn,
    ):
        if replayed_ancestors is not None and before_landed is not None:
            replayed_ancestors.update(landed_shas - before_landed)
        return
    replay_commit_into_fn(
        item, run_git, replayed, ejected, later_items=items_to_replay[idx + 1 :],
        convergence_ref=convergence_ref, replayed_ancestors=replayed_ancestors,
        supersedes_credit=supersedes_credit, landed_shas=landed_shas,
        external_later_items_fn=external_later_items_fn, pulled_superseder_out=pulled_superseders,
        base_conflict_set=base_conflict_set, reconcile_merge_back=reconcile_merge_back,
    )
    folded = try_fold_bundle_fn(item, items_to_replay, idx, run_git, replayed, ejected, landed_shas, folded_bundle_shas, has_verified_evidence_fn=has_verified_evidence_fn)
    if folded and replayed_ancestors is not None and before_landed is not None:
        replayed_ancestors.update(landed_shas - before_landed)


def _should_cap_defer_item(
    item: Mapping[str, Any], later_items: Sequence[Mapping[str, Any]], replayed: Sequence[Mapping[str, Any]],
    required_superseder_shas: set[str], max_replayed: int,
) -> bool:
    req_prs = {int(it["attested_by_pr"]) for it in replayed if is_positive_int(it.get("attested_by_pr"))}

    def _is_req(cand: Mapping[str, Any]) -> bool:
        sha = _item_sha(cand)
        return (bool(sha) and sha in required_superseder_shas) or (
            is_positive_int(cand.get("pr_number")) and int(cand["pr_number"]) in req_prs
        )

    return not _is_req(item) and len(replayed) + sum(1 for later in later_items if _is_req(later)) >= max_replayed


def _run_replay_pass(
    items_to_replay: List[Mapping[str, Any]], run_git: Callable[[Sequence[str]], Any],
    replayed: List[Dict[str, Any]], ejected: List[Dict[str, Any]], *,
    replay_step_fn: Callable[..., None], credit_shas_fn: Callable[[Mapping[str, Any], str], Sequence[str]],
    append_superseders_fn: Callable[..., None], convergence_ref: Optional[str], supersedes_credit: Dict[str, Any],
    landed_shas: set[str], base_conflict_set: set[str], reconcile_merge_back: bool,
    max_replayed: int = 0, enforce_required_slots: bool = True,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    queued_shas: Optional[set[str]] = None, order_map: Optional[Mapping[str, int]] = None,
    cap_deferred_out: Optional[List[str]] = None, replayed_ancestors: Optional[set[str]] = None,
) -> None:
    """Shared replay loop for Pass 1 and convergence-isolation Pass 2 (with combine/fold parity)."""
    required_superseder_shas: set[str] = set()
    folded_bundle_shas: set[str] = set()
    idx = 0
    while idx < len(items_to_replay):
        item = items_to_replay[idx]
        raw_sha = _item_sha(item)
        if raw_sha in folded_bundle_shas:
            idx += 1
            continue
        if max_replayed > 0:
            if len(replayed) >= max_replayed:
                break
            if enforce_required_slots and _should_cap_defer_item(
                item, items_to_replay[idx + 1 :], replayed, required_superseder_shas, max_replayed,
            ):
                if cap_deferred_out is not None and raw_sha:
                    cap_deferred_out.append(raw_sha)
                idx += 1
                continue
        pulled_superseders: List[Mapping[str, Any]] = []
        replay_step_fn(
            item, items_to_replay, idx, run_git, replayed, ejected,
            convergence_ref=convergence_ref, supersedes_credit=supersedes_credit, landed_shas=landed_shas,
            folded_bundle_shas=folded_bundle_shas, external_later_items_fn=external_later_items_fn,
            pulled_superseders=pulled_superseders, base_conflict_set=base_conflict_set, reconcile_merge_back=reconcile_merge_back,
            replayed_ancestors=replayed_ancestors,
        )
        if enforce_required_slots:
            required_superseder_shas.update(s.lower() for s in credit_shas_fn(supersedes_credit, raw_sha))
            if queued_shas is not None:
                append_superseders_fn(items_to_replay, idx, raw_sha, pulled_superseders, queued_shas, order_map)
        idx += 1
