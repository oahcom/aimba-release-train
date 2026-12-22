#!/usr/bin/env python3
"""PR-level Owner REJECT scope validation, safe integrated replay, and traceable notification."""
from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("owner_rejection", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.owner_rejection", sys.modules[__name__])

from release_train_git_utils import _require_hex40, _run_git, merge_tree_conflicts
from release_train_integration import replay_verified_commits
from release_train_evidence import _patch_id
from _owner_approval_stage import MAIN_PROMOTION_APPROVAL_TAG, normalize_approval_tag

_PR_TOKEN_RE = re.compile(r"^(?:PR#?|#)?([1-9]\d*)$")
_BATCH_BLOCK_TOKENS = frozenset({"batch_block", "[batch_block]"})
DEFAULT_MAX_OWNER_REJECT_ROUNDS = 3

class ReplayConflictError(RuntimeError):
    def __init__(self, message: str, *, rejected_prs: Sequence[int] = (), conflict_chain: Sequence[Dict[str, Any]] = ()) -> None:
        super().__init__(message)
        self.rejected_prs: Tuple[int, ...] = tuple(sorted(set(int(n) for n in rejected_prs)))
        self.conflict_chain: Tuple[Dict[str, Any], ...] = tuple(dict(item) for item in conflict_chain)

def parse_rejection_scope(
    raw_rejected: str,
    *,
    verdict: str,
    expected_owner: str,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> Tuple[Optional[Tuple[int, ...]], bool, str]:
    tag = normalize_approval_tag(expected_approval_tag)
    clean = (raw_rejected or "").strip()
    if not clean:
        return None, False, f"Owner {expected_owner}: empty rejected_prs in {tag} block (Fail-Closed)"
    low = clean.lower()
    if verdict == "REJECT":
        if low in _BATCH_BLOCK_TOKENS:
            return (), True, "OK"
        if low in ("none", "[]"):
            return None, False, (
                f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers "
                f"or explicit 'batch_block', got {clean!r}; even in baseline-only review, a clean baseline "
                "must use APPROVE with rejected_prs: none and defects must cite exact PR number(s) (Fail-Closed)"
            )
        inner = clean[1:-1].strip() if clean.startswith("[") and clean.endswith("]") else clean
        if "," in inner:
            tokens = [p.strip() for p in inner.split(",")]
            if any(not p for p in tokens):
                return None, False, f"Owner {expected_owner}: empty element in REJECT rejected_prs {clean!r} (Fail-Closed)"
        else:
            tokens = inner.split()
        if not tokens:
            return None, False, f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers or explicit 'batch_block', got {clean!r} (Fail-Closed)"
        nums: List[int] = []
        for tok in tokens:
            if tok.lower() in _BATCH_BLOCK_TOKENS:
                return None, False, f"Owner {expected_owner}: batch_block cannot be mixed with PR tokens in rejected_prs {clean!r} (Fail-Closed)"
            m = _PR_TOKEN_RE.fullmatch(tok)
            if not m:
                return None, False, f"Owner {expected_owner}: invalid PR token {tok!r} in REJECT rejected_prs {clean!r} (Fail-Closed)"
            nums.append(int(m.group(1)))
        return tuple(sorted(set(nums))), False, "OK"
    if verdict != "APPROVE":
        return None, False, f"Owner {expected_owner}: unsupported verdict {verdict!r} for rejected_prs validation (Fail-Closed)"
    if low in _BATCH_BLOCK_TOKENS:
        return None, False, f"Owner {expected_owner}: contradictory APPROVE verdict with batch_block in rejected_prs (Fail-Closed)"
    if low not in ("none", "[]"):
        found = [int(n) for n in re.findall(r"\b(\d+)\b", clean)]
        if found:
            return None, False, f"Owner {expected_owner}: contradictory APPROVE verdict with non-empty rejected_prs {found!r} (Fail-Closed)"
        return None, False, f"Owner {expected_owner}: APPROVE verdict requires rejected_prs to be 'none' or '[]', got {clean!r} (Fail-Closed)"
    return (), False, "OK"

def validate_rejection_decision(approval_decision: Any, *, active_pr_numbers: Sequence[int]) -> Tuple[Tuple[int, ...], bool]:
    if (
        getattr(approval_decision, "is_bug", False)
        or str(getattr(approval_decision, "verdict", "") or "").strip().upper() == "UNKNOWN"
        or bool(getattr(approval_decision, "unknown_owners", ()))
    ):
        reason = str(getattr(approval_decision, "reason", "") or "unknown_protocol_bug")
        raise RuntimeError(f"Fail-Closed: Owner gate encountered system/protocol BUG (verdict=UNKNOWN), not business REJECT (reason={reason})")
    if getattr(approval_decision, "approved", None) is True:
        return (), False
    if bool(getattr(approval_decision, "batch_block", False)):
        return (), True
    rej: Set[int] = set()
    for item in getattr(approval_decision, "rejected_prs", ()) or ():
        try:
            num = int(item)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"Fail-Closed: invalid rejected_prs entry {item!r} in Owner REJECT") from exc
        if num <= 0:
            raise RuntimeError(f"Fail-Closed: non-positive PR number {num!r} in Owner REJECT")
        rej.add(num)
    if not rej:
        reason = str(getattr(approval_decision, "reason", "") or "missing_rejection_scope")
        raise RuntimeError(f"Fail-Closed: Owner REJECT must specify non-empty rejected_prs or explicit batch_block (reason={reason})")
    unknown = sorted(rej - {int(n) for n in active_pr_numbers})
    if unknown:
        raise RuntimeError("Fail-Closed: Owner REJECT cited PR(s) outside the reviewed batch: " + ", ".join(f"#{n}" for n in unknown))
    return tuple(sorted(rej)), False

def _reset_isolation_head(repo_dir: str, current_sha: str, pr_num: int) -> None:
    _run_git(repo_dir, ["cherry-pick", "--abort"])
    rst = _run_git(repo_dir, ["reset", "--hard", current_sha])
    if rst.returncode != 0:
        raise RuntimeError(f"Fail-Closed: cannot reset temporary isolation branch after skipping PR #{pr_num}: {rst.stderr.strip()}")
    vh = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if vh.returncode != 0 or vh.stdout.strip() != current_sha:
        raise RuntimeError(f"Fail-Closed: temporary isolation branch HEAD mismatch after skipping PR #{pr_num}: expected {current_sha}, got {vh.stdout.strip() or vh.stderr.strip()}")

def _check_convergence_conflict(
    convergence_ref: str, target_sha: str, run_git: Callable[..., Any],
    base_conflict: bool, base_conflict_set: Set[str], unavailable_msg: str,
) -> Optional[str]:
    has_c, files = merge_tree_conflicts(convergence_ref, target_sha, run_git)
    if has_c is None:
        raise RuntimeError(unavailable_msg)
    if not has_c:
        return None
    new_c = [f for f in files if f not in base_conflict_set]
    if base_conflict and not new_c:
        return None
    shown = new_c if base_conflict else files
    return f": {', '.join(shown[:5])}" if shown else ""

def isolate_and_replay_remaining_prs(
    candidates: Sequence[Any], *, rejected_prs: Sequence[int], base_sha: str, staging_branch: str, repo_dir: str,
    resolve_candidate_commits: Callable[..., Tuple[List[str], Optional[str]]],
    exclude_refs: Sequence[str] = (), promoted_patch_ids: Optional[Set[str]] = None,
    convergence_ref: Optional[str] = None, cascade_skipped_out: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, List[Any]]:
    clean_base = _require_hex40(base_sha, "base_sha")
    rej_set = {int(n) for n in rejected_prs}
    surviving = [c for c in candidates if int(c.pr_number) not in rej_set]
    if not surviving:
        return clean_base, []
    orig_head = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if orig_head.returncode != 0:
        raise RuntimeError(f"Fail-Closed: cannot inspect HEAD before isolation replay: {orig_head.stderr.strip()}")
    orig_sha = _require_hex40(orig_head.stdout, "original HEAD")
    sym = _run_git(repo_dir, ["symbolic-ref", "--short", "-q", "HEAD"])
    orig_ref = sym.stdout.strip() if sym.returncode == 0 else None
    temp_br = f"{staging_branch}-isolate-{uuid.uuid4().hex[:8]}"
    br_ref = f"refs/heads/{temp_br}"
    created = False
    active_exc: Optional[BaseException] = None
    try:
        ex = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", br_ref])
        if ex.returncode == 0:
            raise RuntimeError(f"Fail-Closed: temporary isolation branch already exists: {temp_br}")
        if ex.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary isolation branch {temp_br}: {ex.stderr.strip()}")
        co = _run_git(repo_dir, ["checkout", "-b", temp_br, clean_base])
        if co.returncode != 0:
            raise RuntimeError(f"Fail-Closed: cannot create local isolation staging {temp_br}: {co.stderr.strip()}")
        created = True
        skip_pids = set(promoted_patch_ids or ())
        cur_sha = clean_base
        replayed: List[Any] = []
        rej_label = ", ".join(f"#{n}" for n in sorted(rej_set))
        run_git = lambda git_args: _run_git(repo_dir, git_args)
        base_c, base_cset = False, set()
        if convergence_ref:
            ic, ifiles = merge_tree_conflicts(convergence_ref, clean_base, run_git)
            if ic is None:
                raise RuntimeError("Fail-Closed: merge-tree convergence check unavailable")
            base_c, base_cset = bool(ic), (set(ifiles) if ic else set())
        for cand in surviving:
            commits, r_err = resolve_candidate_commits(repo_dir, cand, clean_base, exclude_refs=exclude_refs)
            if r_err:
                raise ReplayConflictError(
                    f"Fail-Closed: surviving PR #{cand.pr_number} cannot be resolved after isolating {rej_label}: {r_err}",
                    rejected_prs=sorted(rej_set), conflict_chain=[{"pr_number": cand.pr_number, "sha": cand.sha, "reason": r_err}],
                )
            if getattr(cand, "is_open_pr", False) and skip_pids:
                commits = [c for c in commits if not ((pid := _patch_id(c, repo_dir)) is not None and pid in skip_pids)]
            if not commits:
                if getattr(cand, "is_open_pr", False):
                    continue
                raise ReplayConflictError(
                    f"Fail-Closed: surviving PR #{cand.pr_number} cannot be resolved after isolating {rej_label}: no_replayable_commits",
                    rejected_prs=sorted(rej_set), conflict_chain=[{"pr_number": cand.pr_number, "sha": cand.sha, "reason": "no_replayable_commits"}],
                )
            _, r_bad = replay_verified_commits([{"commit": {"sha": c}, "pr_number": int(cand.pr_number)} for c in commits], run_git)
            if r_bad:
                if cascade_skipped_out is not None:
                    _reset_isolation_head(repo_dir, cur_sha, int(cand.pr_number))
                    desc = "; ".join(f"{str(it.get('commit') or cand.sha)[:12]}: {str(it.get('reason') or 'replay_failed')}" for it in r_bad)
                    cascade_skipped_out.append({"pr_number": int(cand.pr_number), "sha": str(cand.sha), "stage": "owner_reject_cascade", "reason": f"cascade_replay_conflict({rej_label}): {desc}"})
                    continue
                chain = [{"pr_number": int(it.get("number") or cand.pr_number), "sha": str(it.get("commit") or cand.sha), "reason": str(it.get("reason") or "replay_failed")} for it in r_bad]
                raise ReplayConflictError(
                    f"Fail-Closed: isolating rejected PR(s) {rej_label} triggered cascade replay conflict chain: " + "; ".join(f"PR #{it['pr_number']} ({it['sha'][:12]}: {it['reason']})" for it in chain),
                    rejected_prs=sorted(rej_set), conflict_chain=chain,
                )
            hp = _run_git(repo_dir, ["rev-parse", "HEAD"])
            if hp.returncode != 0:
                raise RuntimeError(f"Fail-Closed: cannot read HEAD after replaying PR #{cand.pr_number}: {hp.stderr.strip()}")
            new_sha = _require_hex40(hp.stdout, f"isolated replay head for PR #{cand.pr_number}")
            if convergence_ref and cascade_skipped_out is not None:
                detail = _check_convergence_conflict(convergence_ref, new_sha, run_git, base_c, base_cset, f"Fail-Closed: merge-tree convergence check unavailable after replaying PR #{cand.pr_number}")
                if detail is not None:
                    _reset_isolation_head(repo_dir, cur_sha, int(cand.pr_number))
                    cascade_skipped_out.append({"pr_number": int(cand.pr_number), "sha": str(cand.sha), "stage": "owner_reject_cascade", "reason": f"merge_back_conflict_with_release_branch{detail}"})
                    continue
            cur_sha = new_sha
            replayed.append(cand)
        if convergence_ref and cur_sha != clean_base and cascade_skipped_out is None:
            detail = _check_convergence_conflict(convergence_ref, cur_sha, run_git, base_c, base_cset, "Fail-Closed: merge-tree convergence check unavailable for isolated replay")
            if detail is not None:
                chain = [{"pr_number": int(c.pr_number), "sha": str(c.sha), "reason": f"merge_back_conflict_with_release_branch{detail}"} for c in replayed]
                raise ReplayConflictError(f"Fail-Closed: isolating rejected PR(s) {rej_label} would cause release merge main conflict{detail}", rejected_prs=sorted(rej_set), conflict_chain=chain)
        return cur_sha, replayed
    except BaseException as exc:
        active_exc = exc
        raise
    finally:
        errs: List[str] = []
        rst = _run_git(repo_dir, ["checkout", orig_ref] if orig_ref else ["checkout", "--detach", orig_sha])
        if rst.returncode != 0:
            errs.append(f"cannot restore checkout after isolation replay: {rst.stderr.strip()}")
        if created and _run_git(repo_dir, ["show-ref", "--verify", "--quiet", br_ref]).returncode == 0:
            d = _run_git(repo_dir, ["branch", "-D", temp_br])
            if d.returncode != 0:
                errs.append(f"cannot clean temporary isolation branch {temp_br}: {d.stderr.strip()}")
        if errs:
            msg = f"Fail-Closed: {'; '.join(errs)}"
            if active_exc is None:
                raise RuntimeError(msg)
            print(f"WARNING: cleanup failed while unwinding isolation replay ({msg})", file=sys.stderr)

def format_integrated_pr_rejection_comment(
    pr_number: int, *, owner_id: str, verdict_summary: str, session_id: str, today_branch: str, release_sha: str,
) -> str:
    co = (owner_id or "UNKNOWN").strip().upper()
    cs = (session_id or "unknown").strip()
    cm = (verdict_summary or "Rejected by Owner release approval gate").strip()
    csha = (release_sha or "").strip()[:12] or "unknown"
    return (
        f"<!-- aimba-owner-reject-isolation: pr=#{int(pr_number)} owner={co} -->\n"
        f"**Release Train Owner Gate — PR #{int(pr_number)} Isolated from Promotion Batch**\n\n"
        f"- **Owner ID**: `{co}`\n- **Session ID**: `{cs}`\n- **Reviewed Staging SHA**: `{csha}`\n"
        f"- **Integration Branch Preserved (Untouched)**: `{today_branch}`\n- **Verdict Summary**: {cm}\n\n"
        "This already-integrated PR was excluded from the current `main` promotion replay so "
        "unrelated PRs in the batch can proceed safely without rewriting the remote integration branch. "
        "Please address the Owner review finding in a follow-up fix PR."
    )

def extract_owner_rejection_metadata(approval_decision: Any) -> Dict[int, Dict[str, str]]:
    meta: Dict[int, Dict[str, str]] = {}
    for item in getattr(approval_decision, "approvals", ()) or ():
        if getattr(item, "verdict", "") != "REJECT":
            continue
        info = {
            "owner_id": str(getattr(item, "owner", "") or "UNKNOWN"),
            "session_id": str(getattr(item, "session_id", "") or "unknown"),
            "summary": str(getattr(item, "summary", "") or getattr(approval_decision, "reason", "") or ""),
            "release_sha": str(getattr(item, "release_sha", "") or ""),
        }
        for pr_num in getattr(item, "rejected_prs", ()) or ():
            meta.setdefault(int(pr_num), info)
    return meta

def notify_rejected_integrated_prs(
    gh: Any, rejected_prs: Sequence[int], *, metadata_by_pr: Mapping[int, Mapping[str, str]],
    today_branch: str, fallback_reason: str = "Rejected by Owner release approval gate",
) -> Tuple[List[int], List[Dict[str, Any]]]:
    notified: List[int] = []
    errors: List[Dict[str, Any]] = []
    comment_fn, label_fn = getattr(gh, "comment_pr", None), getattr(gh, "add_pr_label", None)
    for pr_num in sorted({int(n) for n in rejected_prs}):
        info = metadata_by_pr.get(pr_num, {})
        owner_id = str(info.get("owner_id") or "UNKNOWN")
        summary = str(info.get("summary") or fallback_reason)
        body = format_integrated_pr_rejection_comment(
            pr_num, owner_id=owner_id, verdict_summary=summary,
            session_id=str(info.get("session_id") or "unknown"),
            today_branch=today_branch, release_sha=str(info.get("release_sha") or ""),
        )
        if callable(label_fn):
            try:
                label_fn(pr_num, "release-ejected")
            except Exception as exc:
                errors.append({"pr_number": pr_num, "error": f"label_release_ejected_failed: {type(exc).__name__}: {exc}"})
                print(f"OWNER_REJECT WARNING: failed to apply release-ejected label on PR #{pr_num}: {type(exc).__name__}: {exc}", file=sys.stderr)
        if not callable(comment_fn):
            errors.append({"pr_number": pr_num, "error": "comment_pr_unavailable"})
            continue
        try:
            comment_fn(pr_num, body)
            notified.append(pr_num)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            errors.append({"pr_number": pr_num, "error": err})
            print(f"OWNER_REJECT WARNING: failed to post Owner REJECT isolation comment on integrated PR #{pr_num}: {err}", file=sys.stderr)
        try:
            from release_train_issue_close import bounce_back_linked_issues
            bounce_back_linked_issues(gh, pr_num, f"Owner {owner_id} REJECT on {today_branch}: {summary}")
        except Exception as exc:
            print(f"WARNING: failed to bounce back linked issues for Owner-rejected PR #{pr_num}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return notified, errors
