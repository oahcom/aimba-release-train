"""PR-level Owner REJECT scope validation, safe integrated replay, and traceable notification."""
from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple


sys.modules.setdefault("release_train_owner_rejection", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_owner_rejection", sys.modules[__name__])

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_integration import replay_verified_commits
from release_train_integration_evidence import _patch_id
from release_train_git_utils import _require_hex40, _run_git, merge_tree_conflicts

_PR_TOKEN_RE = re.compile(r"^(?:PR#?|#)?([1-9]\d*)$")
_BATCH_BLOCK_TOKENS = frozenset({"batch_block", "[batch_block]"})
DEFAULT_MAX_OWNER_REJECT_ROUNDS = 3


class ReplayConflictError(RuntimeError):
    """Raised Fail-Closed when isolating rejected PR(s) triggers a cascade cherry-pick conflict chain."""

    def __init__(
        self,
        message: str,
        *,
        rejected_prs: Sequence[int] = (),
        conflict_chain: Sequence[Dict[str, Any]] = (),
    ) -> None:
        super().__init__(message)
        self.rejected_prs: Tuple[int, ...] = tuple(sorted(set(int(n) for n in rejected_prs)))
        self.conflict_chain: Tuple[Dict[str, Any], ...] = tuple(dict(item) for item in conflict_chain)


def parse_rejection_scope(
    raw_rejected: str,
    *,
    verdict: str,
    expected_owner: str,
) -> Tuple[Optional[Tuple[int, ...]], bool, str]:
    """Parse and validate `rejected_prs` / explicit `batch_block` scope (Fail-Closed)."""
    clean_raw = (raw_rejected or "").strip()
    if not clean_raw:
        return None, False, f"Owner {expected_owner}: empty rejected_prs in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"

    lowered = clean_raw.lower()
    if verdict == "REJECT":
        if lowered in _BATCH_BLOCK_TOKENS:
            return (), True, "OK"
        if lowered in ("none", "[]"):
            return None, False, (
                f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers "
                f"or explicit 'batch_block', got {clean_raw!r}; even in baseline-only review, a clean baseline "
                "must use APPROVE with rejected_prs: none and defects must cite exact PR number(s) (Fail-Closed)"
            )
        inner = clean_raw[1:-1].strip() if clean_raw.startswith("[") and clean_raw.endswith("]") else clean_raw
        if "," in inner:
            tokens = [part.strip() for part in inner.split(",")]
            if any(not part for part in tokens):
                return None, False, f"Owner {expected_owner}: empty element in REJECT rejected_prs {clean_raw!r} (Fail-Closed)"
        else:
            tokens = inner.split()
        if not tokens:
            return None, False, (
                f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers "
                f"or explicit 'batch_block', got {clean_raw!r} (Fail-Closed)"
            )
        parsed_nums: List[int] = []
        for tok in tokens:
            if tok.lower() in _BATCH_BLOCK_TOKENS:
                return None, False, (
                    f"Owner {expected_owner}: batch_block cannot be mixed with PR tokens in rejected_prs "
                    f"{clean_raw!r} (Fail-Closed)"
                )
            match = _PR_TOKEN_RE.fullmatch(tok)
            if not match:
                return None, False, (
                    f"Owner {expected_owner}: invalid PR token {tok!r} in REJECT rejected_prs {clean_raw!r} (Fail-Closed)"
                )
            parsed_nums.append(int(match.group(1)))
        return tuple(sorted(set(parsed_nums))), False, "OK"

    if verdict != "APPROVE":
        return None, False, (
            f"Owner {expected_owner}: unsupported verdict {verdict!r} for rejected_prs validation (Fail-Closed)"
        )

    if lowered in _BATCH_BLOCK_TOKENS:
        return None, False, f"Owner {expected_owner}: contradictory APPROVE verdict with batch_block in rejected_prs (Fail-Closed)"
    if lowered not in ("none", "[]"):
        found_nums = [int(n) for n in re.findall(r"\b(\d+)\b", clean_raw)]
        if found_nums:
            return None, False, (
                f"Owner {expected_owner}: contradictory APPROVE verdict with non-empty rejected_prs {found_nums!r} (Fail-Closed)"
            )
        return None, False, (
            f"Owner {expected_owner}: APPROVE verdict requires rejected_prs to be 'none' or '[]', got {clean_raw!r} (Fail-Closed)"
        )
    return (), False, "OK"


def validate_rejection_decision(
    approval_decision: Any,
    *,
    active_pr_numbers: Sequence[int],
) -> Tuple[Tuple[int, ...], bool]:
    """Validate an Owner `REJECT` decision before PR-level isolation (Fail-Closed)."""
    if (
        getattr(approval_decision, "is_bug", False)
        or str(getattr(approval_decision, "verdict", "") or "").strip().upper() == "UNKNOWN"
        or bool(getattr(approval_decision, "unknown_owners", ()))
    ):
        reason = str(getattr(approval_decision, "reason", "") or "unknown_protocol_bug")
        raise RuntimeError(
            f"Fail-Closed: Owner gate encountered system/protocol BUG (verdict=UNKNOWN), not business REJECT (reason={reason})"
        )
    if getattr(approval_decision, "approved", None) is True:
        return (), False
    if bool(getattr(approval_decision, "batch_block", False)):
        return (), True
    raw_rejected = getattr(approval_decision, "rejected_prs", ()) or ()
    rejected_set: Set[int] = set()
    for item in raw_rejected:
        try:
            num = int(item)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"Fail-Closed: invalid rejected_prs entry {item!r} in Owner REJECT") from exc
        if num <= 0:
            raise RuntimeError(f"Fail-Closed: non-positive PR number {num!r} in Owner REJECT")
        rejected_set.add(num)
    if not rejected_set:
        reason = str(getattr(approval_decision, "reason", "") or "missing_rejection_scope")
        raise RuntimeError(
            f"Fail-Closed: Owner REJECT must specify non-empty rejected_prs or explicit batch_block (reason={reason})"
        )
    unknown = sorted(rejected_set - {int(n) for n in active_pr_numbers})
    if unknown:
        raise RuntimeError(
            "Fail-Closed: Owner REJECT cited PR(s) outside the reviewed batch: "
            + ", ".join(f"#{n}" for n in unknown)
        )
    return tuple(sorted(rejected_set)), False


def _reset_isolation_head(repo_dir: str, current_sha: str, pr_num: int) -> None:
    _run_git(repo_dir, ["cherry-pick", "--abort"])
    rst = _run_git(repo_dir, ["reset", "--hard", current_sha])
    if rst.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot reset temporary isolation branch after skipping PR #{pr_num}: {rst.stderr.strip()}"
        )
    verify_head = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if verify_head.returncode != 0 or verify_head.stdout.strip() != current_sha:
        raise RuntimeError(
            f"Fail-Closed: temporary isolation branch HEAD mismatch after skipping PR #{pr_num}: "
            f"expected {current_sha}, got {verify_head.stdout.strip() or verify_head.stderr.strip()}"
        )


def _init_isolation_branch(repo_dir: str, temp_branch: str, branch_ref: str, clean_base: str) -> None:
    existing = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if existing.returncode == 0:
        raise RuntimeError(f"Fail-Closed: temporary isolation branch already exists: {temp_branch}")
    if existing.returncode != 1:
        raise RuntimeError(
            f"Fail-Closed: cannot inspect temporary isolation branch {temp_branch}: {existing.stderr.strip()}"
        )
    checkout = _run_git(repo_dir, ["checkout", "-b", temp_branch, clean_base])
    if checkout.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot create local isolation staging {temp_branch}: {checkout.stderr.strip()}"
        )


def _cleanup_isolation_branch(
    repo_dir: str,
    original_ref: Optional[str],
    original_sha: str,
    created_temp_branch: bool,
    temp_branch: str,
    branch_ref: str,
    active_exc: Optional[BaseException],
) -> None:
    cleanup_errors: List[str] = []
    restore = _run_git(repo_dir, ["checkout", original_ref] if original_ref else ["checkout", "--detach", original_sha])
    if restore.returncode != 0:
        cleanup_errors.append(f"cannot restore checkout after isolation replay: {restore.stderr.strip()}")
    if created_temp_branch:
        branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            deleted = _run_git(repo_dir, ["branch", "-D", temp_branch])
            if deleted.returncode != 0:
                cleanup_errors.append(f"cannot clean temporary isolation branch {temp_branch}: {deleted.stderr.strip()}")
    if cleanup_errors:
        msg = f"Fail-Closed: {'; '.join(cleanup_errors)}"
        if active_exc is None:
            raise RuntimeError(msg)
        print(f"WARNING: cleanup failed while unwinding isolation replay ({msg})", file=sys.stderr)


def _check_convergence_conflict(
    convergence_ref: str,
    target_sha: str,
    run_git: Callable[..., Any],
    base_conflict: bool,
    base_conflict_set: Set[str],
    unavailable_msg: str,
) -> Optional[str]:
    has_conflict, conflict_files = merge_tree_conflicts(convergence_ref, target_sha, run_git)
    if has_conflict is None:
        raise RuntimeError(unavailable_msg)
    if not has_conflict:
        return None
    new_conflicts = [f for f in conflict_files if f not in base_conflict_set]
    if base_conflict and not new_conflicts:
        return None
    shown_files = new_conflicts if base_conflict else conflict_files
    return f": {', '.join(shown_files[:5])}" if shown_files else ""


def _resolve_surviving_commits(
    repo_dir: str,
    cand: Any,
    clean_base: str,
    exclude_refs: Sequence[str],
    skip_pids: Set[str],
    resolve_candidate_commits: Callable[..., Tuple[List[str], Optional[str]]],
    rejected_set: Set[int],
    rejected_label: str,
) -> Optional[List[str]]:
    commits, resolve_err = resolve_candidate_commits(repo_dir, cand, clean_base, exclude_refs=exclude_refs)
    if resolve_err:
        raise ReplayConflictError(
            f"Fail-Closed: surviving PR #{cand.pr_number} cannot be resolved after isolating {rejected_label}: {resolve_err}",
            rejected_prs=sorted(rejected_set),
            conflict_chain=[{"pr_number": cand.pr_number, "sha": cand.sha, "reason": resolve_err}],
        )
    if getattr(cand, "is_open_pr", False) and skip_pids:
        commits = [
            csha for csha in commits
            if not ((pid := _patch_id(csha, repo_dir)) is not None and pid in skip_pids)
        ]
    if commits:
        return commits
    if getattr(cand, "is_open_pr", False):
        return None
    raise ReplayConflictError(
        f"Fail-Closed: surviving PR #{cand.pr_number} cannot be resolved after isolating {rejected_label}: no_replayable_commits",
        rejected_prs=sorted(rejected_set),
        conflict_chain=[{"pr_number": cand.pr_number, "sha": cand.sha, "reason": "no_replayable_commits"}],
    )


def _handle_replay_failure(
    repo_dir: str,
    cand: Any,
    current_sha: str,
    replay_bad: Sequence[Mapping[str, Any]],
    rejected_set: Set[int],
    rejected_label: str,
    cascade_skipped_out: Optional[List[Dict[str, Any]]],
) -> None:
    if cascade_skipped_out is not None:
        _reset_isolation_head(repo_dir, current_sha, int(cand.pr_number))
        bad_desc = "; ".join(
            f"{str(it.get('commit') or cand.sha)[:12]}: {str(it.get('reason') or 'replay_failed')}"
            for it in replay_bad
        )
        cascade_skipped_out.append({
            "pr_number": int(cand.pr_number),
            "sha": str(cand.sha),
            "stage": "owner_reject_cascade",
            "reason": f"cascade_replay_conflict({rejected_label}): {bad_desc}",
        })
        return
    chain = [
        {
            "pr_number": int(item.get("number") or cand.pr_number),
            "sha": str(item.get("commit") or cand.sha),
            "reason": str(item.get("reason") or "replay_failed"),
        }
        for item in replay_bad
    ]
    chain_desc = "; ".join(f"PR #{it['pr_number']} ({it['sha'][:12]}: {it['reason']})" for it in chain)
    raise ReplayConflictError(
        f"Fail-Closed: isolating rejected PR(s) {rejected_label} triggered cascade replay conflict chain: {chain_desc}",
        rejected_prs=sorted(rejected_set),
        conflict_chain=chain,
    )


def _replay_single_candidate(
    repo_dir: str,
    cand: Any,
    *,
    clean_base: str,
    current_sha: str,
    exclude_refs: Sequence[str],
    skip_pids: Set[str],
    resolve_candidate_commits: Callable[..., Tuple[List[str], Optional[str]]],
    run_git: Callable[..., Any],
    rejected_set: Set[int],
    rejected_label: str,
    convergence_ref: Optional[str],
    base_conflict: bool,
    base_conflict_set: Set[str],
    cascade_skipped_out: Optional[List[Dict[str, Any]]],
) -> Optional[str]:
    commits = _resolve_surviving_commits(
        repo_dir, cand, clean_base, exclude_refs, skip_pids,
        resolve_candidate_commits, rejected_set, rejected_label,
    )
    if commits is None:
        return None
    payload = [{"commit": {"sha": csha}, "pr_number": int(cand.pr_number)} for csha in commits]
    _replayed, replay_bad = replay_verified_commits(payload, run_git)
    if replay_bad:
        _handle_replay_failure(repo_dir, cand, current_sha, replay_bad, rejected_set, rejected_label, cascade_skipped_out)
        return None
    head_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if head_proc.returncode != 0:
        raise RuntimeError(f"Fail-Closed: cannot read HEAD after replaying PR #{cand.pr_number}: {head_proc.stderr.strip()}")
    new_sha = _require_hex40(head_proc.stdout, f"isolated replay head for PR #{cand.pr_number}")
    if convergence_ref and cascade_skipped_out is not None:
        detail = _check_convergence_conflict(
            convergence_ref, new_sha, run_git, base_conflict, base_conflict_set,
            f"Fail-Closed: merge-tree convergence check unavailable after replaying PR #{cand.pr_number}",
        )
        if detail is not None:
            _reset_isolation_head(repo_dir, current_sha, int(cand.pr_number))
            cascade_skipped_out.append({
                "pr_number": int(cand.pr_number),
                "sha": str(cand.sha),
                "stage": "owner_reject_cascade",
                "reason": f"merge_back_conflict_with_release_branch{detail}",
            })
            return None
    return new_sha


def _verify_final_convergence(
    convergence_ref: str,
    current_sha: str,
    run_git: Callable[..., Any],
    base_conflict: bool,
    base_conflict_set: Set[str],
    replayed_candidates: Sequence[Any],
    rejected_set: Set[int],
    rejected_label: str,
) -> None:
    detail = _check_convergence_conflict(
        convergence_ref, current_sha, run_git, base_conflict, base_conflict_set,
        "Fail-Closed: merge-tree convergence check unavailable for isolated replay",
    )
    if detail is None:
        return
    chain = [
        {
            "pr_number": int(c.pr_number),
            "sha": str(c.sha),
            "reason": f"merge_back_conflict_with_release_branch{detail}",
        }
        for c in replayed_candidates
    ]
    raise ReplayConflictError(
        f"Fail-Closed: isolating rejected PR(s) {rejected_label} would cause release merge main conflict{detail}",
        rejected_prs=sorted(rejected_set),
        conflict_chain=chain,
    )


def isolate_and_replay_remaining_prs(
    candidates: Sequence[Any],
    *,
    rejected_prs: Sequence[int],
    base_sha: str,
    staging_branch: str,
    repo_dir: str,
    resolve_candidate_commits: Callable[..., Tuple[List[str], Optional[str]]],
    exclude_refs: Sequence[str] = (),
    promoted_patch_ids: Optional[Set[str]] = None,
    convergence_ref: Optional[str] = None,
    cascade_skipped_out: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, List[Any]]:
    """Filter `rejected_prs` and replay surviving PR commits on a unique temporary local branch."""
    clean_base = _require_hex40(base_sha, "base_sha")
    rejected_set = {int(n) for n in rejected_prs}
    surviving = [c for c in candidates if int(c.pr_number) not in rejected_set]
    if not surviving:
        return clean_base, []

    orig_head = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if orig_head.returncode != 0:
        raise RuntimeError(f"Fail-Closed: cannot inspect HEAD before isolation replay: {orig_head.stderr.strip()}")
    original_sha = _require_hex40(orig_head.stdout, "original HEAD")
    sym = _run_git(repo_dir, ["symbolic-ref", "--short", "-q", "HEAD"])
    original_ref = sym.stdout.strip() if sym.returncode == 0 else None

    temp_branch = f"{staging_branch}-isolate-{uuid.uuid4().hex[:8]}"
    branch_ref = f"refs/heads/{temp_branch}"
    created_temp_branch = False
    active_exc: Optional[BaseException] = None
    try:
        _init_isolation_branch(repo_dir, temp_branch, branch_ref, clean_base)
        created_temp_branch = True

        skip_pids = set(promoted_patch_ids or ())
        current_sha = clean_base
        replayed_candidates: List[Any] = []
        rejected_label = ", ".join(f"#{n}" for n in sorted(rejected_set))
        run_git = lambda git_args: _run_git(repo_dir, git_args)
        base_conflict = False
        base_conflict_set: Set[str] = set()
        if convergence_ref:
            initial_conflict, initial_files = merge_tree_conflicts(convergence_ref, clean_base, run_git)
            if initial_conflict is None:
                raise RuntimeError("Fail-Closed: merge-tree convergence check unavailable")
            base_conflict = bool(initial_conflict)
            base_conflict_set = set(initial_files) if base_conflict else set()

        for cand in surviving:
            new_sha = _replay_single_candidate(
                repo_dir, cand, clean_base=clean_base, current_sha=current_sha,
                exclude_refs=exclude_refs, skip_pids=skip_pids,
                resolve_candidate_commits=resolve_candidate_commits, run_git=run_git,
                rejected_set=rejected_set, rejected_label=rejected_label,
                convergence_ref=convergence_ref, base_conflict=base_conflict,
                base_conflict_set=base_conflict_set, cascade_skipped_out=cascade_skipped_out,
            )
            if new_sha is not None:
                current_sha = new_sha
                replayed_candidates.append(cand)

        if convergence_ref and current_sha != clean_base and cascade_skipped_out is None:
            _verify_final_convergence(
                convergence_ref, current_sha, run_git, base_conflict, base_conflict_set,
                replayed_candidates, rejected_set, rejected_label,
            )
        return current_sha, replayed_candidates
    except BaseException as exc:
        active_exc = exc
        raise
    finally:
        _cleanup_isolation_branch(
            repo_dir, original_ref, original_sha, created_temp_branch, temp_branch, branch_ref, active_exc,
        )

def format_integrated_pr_rejection_comment(
    pr_number: int,
    *,
    owner_id: str,
    verdict_summary: str,
    session_id: str,
    today_branch: str,
    release_sha: str,
) -> str:
    """Format a traceable isolation notice for a rejected already-integrated PR."""
    clean_owner = (owner_id or "UNKNOWN").strip().upper()
    clean_session = (session_id or "unknown").strip()
    clean_summary = (verdict_summary or "Rejected by Owner release approval gate").strip()
    clean_sha = (release_sha or "").strip()[:12] or "unknown"
    return (
        f"<!-- aimba-owner-reject-isolation: pr=#{int(pr_number)} owner={clean_owner} -->\n"
        f"**Release Train Owner Gate — PR #{int(pr_number)} Isolated from Promotion Batch**\n\n"
        f"- **Owner ID**: `{clean_owner}`\n"
        f"- **Session ID**: `{clean_session}`\n"
        f"- **Reviewed Staging SHA**: `{clean_sha}`\n"
        f"- **Integration Branch Preserved (Untouched)**: `{today_branch}`\n"
        f"- **Verdict Summary**: {clean_summary}\n\n"
        "This already-integrated PR was excluded from the current `main` promotion replay so "
        "unrelated PRs in the batch can proceed safely without rewriting the remote integration branch. "
        "Please address the Owner review finding in a follow-up fix PR."
    )


def extract_owner_rejection_metadata(approval_decision: Any) -> Dict[int, Dict[str, str]]:
    """Extract per-PR `(owner_id, session_id, summary, release_sha)` from an `ApprovalGateDecision`."""
    meta: Dict[int, Dict[str, str]] = {}
    for item in getattr(approval_decision, "approvals", ()) or ():
        if getattr(item, "verdict", "") != "REJECT":
            continue
        owner_id = str(getattr(item, "owner", "") or "UNKNOWN")
        session_id = str(getattr(item, "session_id", "") or "unknown")
        summary = str(getattr(item, "summary", "") or getattr(approval_decision, "reason", "") or "")
        release_sha = str(getattr(item, "release_sha", "") or "")
        for pr_num in getattr(item, "rejected_prs", ()) or ():
            meta.setdefault(
                int(pr_num),
                {"owner_id": owner_id, "session_id": session_id, "summary": summary, "release_sha": release_sha},
            )
    return meta


def notify_rejected_integrated_prs(
    gh: Any,
    rejected_prs: Sequence[int],
    *,
    metadata_by_pr: Mapping[int, Mapping[str, str]],
    today_branch: str,
    fallback_reason: str = "Rejected by Owner release approval gate",
) -> Tuple[List[int], List[Dict[str, Any]]]:
    """Post traceable isolation comments on rejected integrated PRs with transient API error tolerance."""
    notified: List[int] = []
    errors: List[Dict[str, Any]] = []
    comment_fn = getattr(gh, "comment_pr", None)
    label_fn = getattr(gh, "add_pr_label", None)
    for pr_num in sorted({int(n) for n in rejected_prs}):
        info = metadata_by_pr.get(pr_num, {})
        body = format_integrated_pr_rejection_comment(
            pr_num,
            owner_id=str(info.get("owner_id") or "UNKNOWN"),
            verdict_summary=str(info.get("summary") or fallback_reason),
            session_id=str(info.get("session_id") or "unknown"),
            today_branch=today_branch,
            release_sha=str(info.get("release_sha") or ""),
        )
        if callable(label_fn):
            try:
                label_fn(pr_num, "release-ejected")
            except Exception as exc:
                label_err = f"label_release_ejected_failed: {type(exc).__name__}: {exc}"
                errors.append({"pr_number": pr_num, "error": label_err})
                print(
                    f"OWNER_REJECT WARNING: failed to apply release-ejected label on PR #{pr_num}: {type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
        if not callable(comment_fn):
            errors.append({"pr_number": pr_num, "error": "comment_pr_unavailable"})
            continue
        try:
            comment_fn(pr_num, body)
            notified.append(pr_num)
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            errors.append({"pr_number": pr_num, "error": err_msg})
            print(f"OWNER_REJECT WARNING: failed to post Owner REJECT isolation comment on integrated PR #{pr_num}: {err_msg}", file=sys.stderr)
        try:
            from release_train_issue_close import bounce_back_linked_issues

            owner_id = str(info.get("owner_id") or "UNKNOWN")
            verdict_summary = str(info.get("summary") or fallback_reason)
            bounce_back_linked_issues(
                gh,
                pr_num,
                f"Owner {owner_id} REJECT on {today_branch}: {verdict_summary}",
            )
        except Exception as exc:
            print(
                f"WARNING: failed to bounce back linked issues for Owner-rejected PR #{pr_num}: {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )
    return notified, errors
