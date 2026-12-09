"""PR-level Owner REJECT scope validation, safe integrated replay, and traceable notification.

Pure standard-library helper module for Issue #34:
- Enforces structured `rejected_prs` or explicit `batch_block` on Owner `REJECT` verdicts (Fail-Closed).
- Isolates rejected integrated/open PRs on a temporary local staging branch starting from `main_sha`
  without ever rewriting remote `today_branch` (`release/YYYY-MM-DD`).
- Detects cascade cherry-pick conflicts and raises `ReplayConflictError` with exact conflict chain.
- Formats and posts traceable isolation comments (Owner ID, verdict summary, `session_id`) with
  transient API error tolerance so the main promotion state machine is never disrupted.
"""
from __future__ import annotations

import re
import subprocess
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

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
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


def _require_hex40(value: str, label: str) -> str:
    clean = (value or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean):
        raise RuntimeError(f"Fail-Closed: invalid 40-char SHA for {label}: {value!r}")
    return clean


def _run_git(repo_dir: str, args: Sequence[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def parse_rejection_scope(
    raw_rejected: str,
    *,
    verdict: str,
    expected_owner: str,
) -> Tuple[Optional[Tuple[int, ...]], bool, str]:
    """Parse and validate `rejected_prs` / explicit `batch_block` scope for Owner verdicts (Fail-Closed).

    Returns `(rejected_prs, batch_block, reason)`.
    - When `rejected_prs is None`, parsing failed (Fail-Closed) with diagnostic `reason`.
    - For `REJECT`: requires either explicit `batch_block` OR a non-empty list of positive PR numbers.
    - For `APPROVE`: requires `none` or `[]` (no rejected PRs, no `batch_block`).
    """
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
                f"must use APPROVE with rejected_prs: none and defects must cite exact PR number(s) (Fail-Closed)"
            )
        inner = clean_raw[1:-1].strip() if clean_raw.startswith("[") and clean_raw.endswith("]") else clean_raw
        if "," in inner:
            parts = [part.strip() for part in inner.split(",")]
            if any(not part for part in parts):
                return None, False, (
                    f"Owner {expected_owner}: empty element in REJECT rejected_prs {clean_raw!r} (Fail-Closed)"
                )
            tokens = parts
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
                    f"Owner {expected_owner}: invalid PR token {tok!r} in REJECT rejected_prs "
                    f"{clean_raw!r} (Fail-Closed)"
                )
            parsed_nums.append(int(match.group(1)))
        return tuple(sorted(set(parsed_nums))), False, "OK"

    # APPROVE verdict
    if lowered in _BATCH_BLOCK_TOKENS:
        return None, False, (
            f"Owner {expected_owner}: contradictory APPROVE verdict with batch_block in rejected_prs (Fail-Closed)"
        )
    if lowered not in ("none", "[]"):
        found_nums = [int(n) for n in re.findall(r"\b(\d+)\b", clean_raw)]
        if found_nums:
            return None, False, (
                f"Owner {expected_owner}: contradictory APPROVE verdict with non-empty rejected_prs "
                f"{found_nums!r} (Fail-Closed)"
            )
        return None, False, (
            f"Owner {expected_owner}: APPROVE verdict requires rejected_prs to be 'none' or '[]', "
            f"got {clean_raw!r} (Fail-Closed)"
        )
    return (), False, "OK"


def validate_rejection_decision(
    approval_decision: Any,
    *,
    active_pr_numbers: Sequence[int],
) -> Tuple[Tuple[int, ...], bool]:
    """Validate an Owner `REJECT` decision before attempting PR-level isolation (Fail-Closed).

    Returns `(actionable_rejected_prs, batch_block)`.
    Raises `RuntimeError` Fail-Closed if the decision is missing `rejected_prs` and not `batch_block`,
    or if none of the cited `rejected_prs` belong to the active reviewed batch.
    """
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
            "Fail-Closed: Owner REJECT must specify non-empty rejected_prs or explicit batch_block "
            f"(reason={reason})"
        )
    active_set = {int(n) for n in active_pr_numbers}
    unknown = sorted(rejected_set - active_set)
    if unknown:
        raise RuntimeError(
            "Fail-Closed: Owner REJECT cited PR(s) outside the reviewed batch: "
            + ", ".join(f"#{n}" for n in unknown)
        )
    return tuple(sorted(rejected_set)), False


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
) -> Tuple[str, List[Any]]:
    """Filter out `rejected_prs` and replay remaining PR commits on a temporary local staging branch.

    Guarantees:
    - Always starts cleanly from `base_sha` (`main_sha`); NEVER modifies `today_branch` or remote refs.
    - Detects cascade cherry-pick conflicts across surviving PRs and raises `ReplayConflictError`
      with the exact conflict chain (`pr_number`, `sha`, `reason`) while cleanly restoring the repo.
    - Cleans up the temporary local staging branch in `finally`.
    """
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
    try:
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
        created_temp_branch = True
        skip_pids = set(promoted_patch_ids or ())
        current_sha = clean_base
        replayed_candidates: List[Any] = []
        for cand in surviving:
            commits, resolve_err = resolve_candidate_commits(
                repo_dir, cand, clean_base, exclude_refs=exclude_refs
            )
            if resolve_err:
                raise ReplayConflictError(
                    f"Fail-Closed: surviving PR #{cand.pr_number} cannot be resolved after isolating "
                    + ", ".join(f"#{n}" for n in sorted(rejected_set))
                    + f": {resolve_err}",
                    rejected_prs=sorted(rejected_set),
                    conflict_chain=[{"pr_number": cand.pr_number, "sha": cand.sha, "reason": resolve_err}],
                )
            if getattr(cand, "is_open_pr", False) and skip_pids:
                filtered_commits: List[str] = []
                for csha in commits:
                    pid = _patch_id(csha, repo_dir)
                    if pid is not None and pid in skip_pids:
                        continue
                    filtered_commits.append(csha)
                commits = filtered_commits
            if not commits:
                if getattr(cand, "is_open_pr", False):
                    continue
                raise ReplayConflictError(
                    f"Fail-Closed: surviving PR #{cand.pr_number} cannot be resolved after isolating "
                    + ", ".join(f"#{n}" for n in sorted(rejected_set))
                    + ": no_replayable_commits",
                    rejected_prs=sorted(rejected_set),
                    conflict_chain=[{"pr_number": cand.pr_number, "sha": cand.sha, "reason": "no_replayable_commits"}],
                )
            payload = [
                {"commit": {"sha": csha}, "pr_number": int(cand.pr_number)}
                for csha in commits
            ]
            _replayed, replay_bad = replay_verified_commits(
                payload,
                lambda git_args: _run_git(repo_dir, git_args),
            )
            if replay_bad:
                chain = [
                    {
                        "pr_number": int(item.get("number") or cand.pr_number),
                        "sha": str(item.get("commit") or cand.sha),
                        "reason": str(item.get("reason") or "replay_failed"),
                    }
                    for item in replay_bad
                ]
                chain_desc = "; ".join(
                    f"PR #{item['pr_number']} ({item['sha'][:12]}: {item['reason']})" for item in chain
                )
                raise ReplayConflictError(
                    "Fail-Closed: isolating rejected PR(s) "
                    + ", ".join(f"#{n}" for n in sorted(rejected_set))
                    + f" triggered cascade replay conflict chain: {chain_desc}",
                    rejected_prs=sorted(rejected_set),
                    conflict_chain=chain,
                )
            head_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
            if head_proc.returncode != 0:
                raise RuntimeError(
                    f"Fail-Closed: cannot read HEAD after replaying PR #{cand.pr_number}: {head_proc.stderr.strip()}"
                )
            current_sha = _require_hex40(head_proc.stdout, f"isolated replay head for PR #{cand.pr_number}")
            replayed_candidates.append(cand)
        return current_sha, replayed_candidates
    finally:
        restore = _run_git(repo_dir, ["checkout", original_ref] if original_ref else ["checkout", "--detach", original_sha])
        if restore.returncode != 0:
            raise RuntimeError(
                f"Fail-Closed: cannot restore checkout after isolation replay: {restore.stderr.strip()}"
            )
        if created_temp_branch:
            branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
            if branch_state.returncode == 0:
                deleted = _run_git(repo_dir, ["branch", "-D", temp_branch])
                if deleted.returncode != 0:
                    raise RuntimeError(
                        f"Fail-Closed: cannot clean temporary isolation branch {temp_branch}: {deleted.stderr.strip()}"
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
    approvals = getattr(approval_decision, "approvals", ()) or ()
    for item in approvals:
        if getattr(item, "verdict", "") != "REJECT":
            continue
        owner_id = str(getattr(item, "owner", "") or "UNKNOWN")
        session_id = str(getattr(item, "session_id", "") or "unknown")
        summary = str(getattr(item, "summary", "") or getattr(approval_decision, "reason", "") or "")
        release_sha = str(getattr(item, "release_sha", "") or "")
        for pr_num in getattr(item, "rejected_prs", ()) or ():
            meta.setdefault(
                int(pr_num),
                {
                    "owner_id": owner_id,
                    "session_id": session_id,
                    "summary": summary,
                    "release_sha": release_sha,
                },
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
    """Post traceable isolation comments on rejected integrated PRs without disrupting promotion state.

    Returns `(notified_prs, notification_errors)`. Transient GitHub API errors are captured and
    logged to stderr rather than raised.
    """
    notified: List[int] = []
    errors: List[Dict[str, Any]] = []
    comment_fn = getattr(gh, "comment_pr", None)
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
        if not callable(comment_fn):
            errors.append({"pr_number": pr_num, "error": "comment_pr_unavailable"})
            continue
        try:
            comment_fn(pr_num, body)
            notified.append(pr_num)
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            errors.append({"pr_number": pr_num, "error": err_msg})
            print(
                f"WARNING: failed to post Owner REJECT isolation comment on integrated PR #{pr_num}: {err_msg}",
                file=sys.stderr,
            )
    return notified, errors
