"""PR-level Owner REJECT scope validation, safe integrated replay, and traceable notification."""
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

from release_train_forward_fix import expand_rejected_prs_for_atomic_bundles
from release_train_integration import replay_verified_commits
from release_train_integration_evidence import _patch_id
from release_train_git_utils import _HEX40_RE, _require_hex40, _run_git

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
        existing = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if existing.returncode == 0:
            raise RuntimeError(f"Fail-Closed: temporary isolation branch already exists: {temp_branch}")
        if existing.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary isolation branch {temp_branch}: {existing.stderr.strip()}")
        checkout = _run_git(repo_dir, ["checkout", "-b", temp_branch, clean_base])
        if checkout.returncode != 0:
            raise RuntimeError(f"Fail-Closed: cannot create local isolation staging {temp_branch}: {checkout.stderr.strip()}")
        created_temp_branch = True

        skip_pids = set(promoted_patch_ids or ())
        current_sha = clean_base
        replayed_candidates: List[Any] = []
        rejected_label = ", ".join(f"#{n}" for n in sorted(rejected_set))
        for cand in surviving:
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
            if not commits:
                if getattr(cand, "is_open_pr", False):
                    continue
                raise ReplayConflictError(
                    f"Fail-Closed: surviving PR #{cand.pr_number} cannot be resolved after isolating {rejected_label}: no_replayable_commits",
                    rejected_prs=sorted(rejected_set),
                    conflict_chain=[{"pr_number": cand.pr_number, "sha": cand.sha, "reason": "no_replayable_commits"}],
                )
            payload = [{"commit": {"sha": csha}, "pr_number": int(cand.pr_number)} for csha in commits]
            _replayed, replay_bad = replay_verified_commits(payload, lambda git_args: _run_git(repo_dir, git_args))
            if replay_bad:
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
            head_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
            if head_proc.returncode != 0:
                raise RuntimeError(f"Fail-Closed: cannot read HEAD after replaying PR #{cand.pr_number}: {head_proc.stderr.strip()}")
            current_sha = _require_hex40(head_proc.stdout, f"isolated replay head for PR #{cand.pr_number}")
            replayed_candidates.append(cand)
        return current_sha, replayed_candidates
    except BaseException as exc:
        active_exc = exc
        raise
    finally:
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
            print(f"WARNING: failed to post Owner REJECT isolation comment on integrated PR #{pr_num}: {err_msg}", file=sys.stderr)
    return notified, errors


_MANIFEST_POLICY_RE = re.compile(
    r"^POLICY\s+(\S+)\s+::.*\breason=commit_is_not_ancestor\b"
)
_MANIFEST_CHECKER_REL = "scripts/ci/check_manifest_base_pointers.py"


def _commits_touch_paths(repo_dir: str, commits: Sequence[str], target_paths: Set[str]) -> bool:
    """Return True if any commit in `commits` modifies a path in `target_paths`."""
    if not target_paths:
        return False
    for csha in commits:
        proc = _run_git(repo_dir, ["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", csha])
        if proc.returncode != 0:
            continue
        for line in proc.stdout.splitlines():
            if line.strip() in target_paths:
                return True
    return False


def isolate_and_replay_with_cascade_recovery(
    candidates: Sequence[Any],
    *,
    rejected_prs: Sequence[int],
    base_sha: str,
    staging_branch: str,
    repo_dir: str,
    resolve_candidate_commits: Callable[..., Tuple[List[str], Optional[str]]],
    exclude_refs: Sequence[str] = (),
    promoted_patch_ids: Optional[Set[str]] = None,
    max_cascade_passes: int = 32,
) -> Tuple[str, List[Any], List[Dict[str, Any]]]:
    """Isolate `rejected_prs` and atomically recover from cascade cherry-pick conflicts.

    Unlike `isolate_and_replay_remaining_prs` (which raises `ReplayConflictError` on the
    first conflict), when a surviving PR conflicts after removing `rejected_prs`, this
    expands that conflicted PR through `expand_rejected_prs_for_atomic_bundles` (preserving
    supersedes_commits atomicity), records exact cascade-isolation diagnostics, and replays
    the remaining conflict-free PRs cleanly on `base_sha`.
    """
    clean_base = _require_hex40(base_sha, "base_sha")
    excluded_set: Set[int] = {int(n) for n in rejected_prs}
    cascade_isolated: List[Dict[str, Any]] = []
    cand_by_pr = {int(c.pr_number): c for c in candidates}

    for _ in range(max(1, int(max_cascade_passes))):
        try:
            head_sha, replayed = isolate_and_replay_remaining_prs(
                candidates,
                rejected_prs=sorted(excluded_set),
                base_sha=clean_base,
                staging_branch=staging_branch,
                repo_dir=repo_dir,
                resolve_candidate_commits=resolve_candidate_commits,
                exclude_refs=exclude_refs,
                promoted_patch_ids=promoted_patch_ids,
            )
            return head_sha, replayed, cascade_isolated
        except ReplayConflictError as exc:
            conflict_prs = [
                int(item["pr_number"])
                for item in exc.conflict_chain
                if item.get("pr_number") is not None
            ]
            if not conflict_prs:
                raise
            surviving_now = [c for c in candidates if int(c.pr_number) not in excluded_set]
            expanded = expand_rejected_prs_for_atomic_bundles(
                conflict_prs, surviving_now, repo_dir=repo_dir
            )
            newly_added = [pr for pr in expanded if pr not in excluded_set]
            if not newly_added:
                raise
            direct_set = set(conflict_prs)
            conflict_desc = ", ".join(f"#{n}" for n in sorted(direct_set))
            for pr_num in newly_added:
                excluded_set.add(pr_num)
                cand_obj = cand_by_pr.get(pr_num)
                if pr_num in direct_set:
                    reason = f"replay_conflict_cascade: {exc}"
                else:
                    reason = (
                        f"atomic_bundle_co_isolated: forward-fix bundle partner of "
                        f"conflicted PR(s) {conflict_desc}"
                    )
                cascade_isolated.append(
                    {
                        "pr_number": pr_num,
                        "sha": getattr(cand_obj, "sha", "") if cand_obj is not None else "",
                        "stage": "replay",
                        "reason": reason,
                    }
                )
    raise RuntimeError(
        f"Fail-Closed: exceeded max_cascade_passes ({max_cascade_passes}) during cascade conflict recovery"
    )


def prescreen_manifest_base_pointers(
    candidates: Sequence[Any],
    *,
    base_sha: str,
    staging_branch: str,
    repo_dir: str,
    resolve_candidate_commits: Callable[..., Tuple[List[str], Optional[str]]],
    exclude_refs: Sequence[str] = (),
    promoted_patch_ids: Optional[Set[str]] = None,
    max_passes: int = 8,
) -> Tuple[List[Any], List[Dict[str, Any]]]:
    """Locally isolate cherry-picked PRs that break `check_manifest_base_pointers.py` POLICY rules.

    When isolating unverified commits rewrites commit SHAs relative to `release/*`, later
    PR manifests whose `base_commit_sha`/`rebase_base_sha` point to rewritten release commits
    fail `Repository hygiene (hard gate)` with `POLICY ... reason=commit_is_not_ancestor`.
    Running this local ~1s check before pushing remote staging CI catches and isolates only
    those exact PRs (plus their minimal atomic bundle and any conflicted dependents) up front.
    """
    if not candidates:
        return [], []
    clean_base = _require_hex40(base_sha, "base_sha")
    checker_in_base = _run_git(repo_dir, ["cat-file", "-e", f"{clean_base}:{_MANIFEST_CHECKER_REL}"])
    if checker_in_base.returncode != 0 and not (Path(repo_dir) / _MANIFEST_CHECKER_REL).is_file():
        return list(candidates), []

    orig_head = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if orig_head.returncode != 0:
        return list(candidates), []
    original_sha = _require_hex40(orig_head.stdout, "original HEAD")
    sym = _run_git(repo_dir, ["symbolic-ref", "--short", "-q", "HEAD"])
    original_ref = sym.stdout.strip() if sym.returncode == 0 else None

    cand_by_pr = {int(c.pr_number): c for c in candidates}
    excluded_set: Set[int] = set()
    isolated_records: List[Dict[str, Any]] = []
    recorded_prs: Set[int] = set()
    temp_branch = f"{staging_branch}-hygiene-{uuid.uuid4().hex[:8]}"
    branch_ref = f"refs/heads/{temp_branch}"
    created_temp_branch = False

    try:
        surviving = list(candidates)
        for _ in range(max(1, int(max_passes))):
            if not surviving:
                break
            try:
                head_sha, replayed, cascade = isolate_and_replay_with_cascade_recovery(
                    candidates,
                    rejected_prs=sorted(excluded_set),
                    base_sha=clean_base,
                    staging_branch=staging_branch,
                    repo_dir=repo_dir,
                    resolve_candidate_commits=resolve_candidate_commits,
                    exclude_refs=exclude_refs,
                    promoted_patch_ids=promoted_patch_ids,
                )
            except Exception as exc:
                print(
                    f"WARNING: manifest base-pointer prescreen replay skipped ({type(exc).__name__}: {exc})",
                    file=sys.stderr,
                )
                return list(candidates), []
            for item in cascade:
                pr_num = int(item["pr_number"])
                excluded_set.add(pr_num)
                if pr_num not in recorded_prs:
                    recorded_prs.add(pr_num)
                    isolated_records.append(item)
            surviving = replayed
            if not surviving or head_sha == clean_base:
                break

            checkout_cmd = ["checkout", "-B", temp_branch, head_sha]
            co = _run_git(repo_dir, checkout_cmd)
            if co.returncode != 0:
                print(
                    f"WARNING: manifest base-pointer prescreen checkout failed: {co.stderr.strip()}",
                    file=sys.stderr,
                )
                return list(candidates), []
            created_temp_branch = True

            checker_file = Path(repo_dir) / _MANIFEST_CHECKER_REL
            if not checker_file.is_file():
                break
            try:
                chk = subprocess.run(
                    [sys.executable, str(checker_file), "--commit", head_sha],
                    cwd=repo_dir,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=120,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                print(
                    f"WARNING: manifest base-pointer prescreen execution error: {exc}",
                    file=sys.stderr,
                )
                break
            if chk.returncode == 0:
                return surviving, isolated_records

            offending_paths: Set[str] = set()
            for line in (chk.stdout or "").splitlines():
                m = _MANIFEST_POLICY_RE.match(line.strip())
                if m:
                    offending_paths.add(m.group(1).strip())
            if not offending_paths:
                # Non-ancestor POLICY not present (e.g. exit 2 INCOMPLETE or unrelated check)
                break

            offending_prs: List[int] = []
            for cand in surviving:
                commits, err = resolve_candidate_commits(
                    repo_dir, cand, clean_base, exclude_refs=exclude_refs
                )
                if err or not commits:
                    continue
                if _commits_touch_paths(repo_dir, commits, offending_paths):
                    offending_prs.append(int(cand.pr_number))
            if not offending_prs:
                break

            expanded = expand_rejected_prs_for_atomic_bundles(
                offending_prs, surviving, repo_dir=repo_dir
            )
            newly_added = [pr for pr in expanded if pr not in excluded_set]
            if not newly_added:
                break
            direct_offenders = set(offending_prs)
            offender_label = ", ".join(f"#{n}" for n in sorted(direct_offenders))
            paths_label = ", ".join(sorted(offending_paths)[:6])
            for pr_num in newly_added:
                excluded_set.add(pr_num)
                if pr_num not in recorded_prs:
                    recorded_prs.add(pr_num)
                    cand_obj = cand_by_pr.get(pr_num)
                    if pr_num in direct_offenders:
                        reason = (
                            f"manifest_base_pointer_policy: non-ancestor base_commit_sha/rebase_base_sha "
                            f"after decoupled cherry-pick ({paths_label})"
                        )
                        stage = "hygiene"
                    else:
                        reason = (
                            f"atomic_bundle_co_isolated: forward-fix bundle partner of "
                            f"manifest-pointer-isolated PR(s) {offender_label}"
                        )
                        stage = "hygiene"
                    isolated_records.append(
                        {
                            "pr_number": pr_num,
                            "sha": getattr(cand_obj, "sha", "") if cand_obj is not None else "",
                            "stage": stage,
                            "reason": reason,
                        }
                    )
            surviving = [c for c in surviving if int(c.pr_number) not in excluded_set]

        return surviving, isolated_records
    finally:
        _run_git(repo_dir, ["checkout", original_ref] if original_ref else ["checkout", "--detach", original_sha])
        if created_temp_branch:
            if _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref]).returncode == 0:
                _run_git(repo_dir, ["branch", "-D", temp_branch])
