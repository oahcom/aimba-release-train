"""PR-level Owner REJECT scope validation, safe integrated replay, and traceable notification."""
from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit


sys.modules.setdefault("release_train_owner_rejection", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_owner_rejection", sys.modules[__name__])

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_forward_fix import expand_rejected_prs_for_atomic_bundles
from release_train_integration import replay_verified_commits
from release_train_integration_evidence import _patch_id
from release_train_git_utils import _HEX40_RE, _require_hex40, _run_git, merge_tree_conflicts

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
    convergence_ref: Optional[str] = None,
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
        if convergence_ref and current_sha != clean_base:
            run_git = lambda git_args: _run_git(repo_dir, git_args)
            base_conflict, _ = merge_tree_conflicts(convergence_ref, clean_base, run_git)
            if base_conflict is False:
                has_conflict, conflict_files = merge_tree_conflicts(convergence_ref, current_sha, run_git)
                if has_conflict:
                    detail = f": {', '.join(conflict_files[:5])}" if conflict_files else ""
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
                print(f"WARNING: failed to apply release-ejected label on PR #{pr_num}: {type(exc).__name__}: {exc}", file=sys.stderr)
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


_MANIFEST_ROOT = "14-ai-development/work-items"
_MANIFEST_SELF_REPOSITORY = "oahcom/AiMemoryBrainArchitecture"
_MANIFEST_GITHUB_REPO_RE = re.compile(
    r"(?:^|[/@:])github\.com[:/]([^/\s]+/[^/\s?#]+)",
    re.IGNORECASE,
)
_MANIFEST_BASE_POINTER_FIELDS = frozenset({
    "base_commit_sha",
    "baseline_commit",
    "base_sha",
    "baseline_merge_commit_sha",
    "merge_base_commit_sha",
    "refreshed_base_commit",
    "base_commit",
    "merge_base_commit",
    "rebase_base_sha",
    "rebase_commit",
    "main_base_sha",
})
_MANIFEST_EXCLUDED_TOP_SUBTREES = frozenset({"review"})
_MANIFEST_EXCLUDED_SUFFIXES = ("_note", "_source")


def _normalize_manifest_repository(value: Any) -> str:
    """Normalize a manifest ``repository`` declaration (Fail-Closed to self repository)."""
    candidate: Any = value
    if isinstance(value, Mapping):
        candidate = value.get("name")
        if not isinstance(candidate, str) or not candidate.strip():
            candidate = value.get("url")
    if not isinstance(candidate, str) or not candidate.strip():
        return _MANIFEST_SELF_REPOSITORY
    candidate = candidate.strip()
    if (
        "/" in candidate
        and "://" not in candidate
        and "github.com" not in candidate.lower()
        and "@" not in candidate
    ):
        parts = candidate.strip("/").split("/")
        if len(parts) == 2 and all(parts):
            return f"{parts[0]}/{parts[1].removesuffix('.git')}"
    match = _MANIFEST_GITHUB_REPO_RE.search(candidate)
    if match is not None:
        parts = match.group(1).strip("/").split("/")
        if len(parts) == 2 and all(parts):
            return f"{parts[0]}/{parts[1].removesuffix('.git')}"
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        parsed = None
    if parsed is not None and parsed.hostname and parsed.hostname.lower() == "github.com":
        parts = parsed.path.strip("/").split("/")
        if len(parts) == 2 and all(parts):
            return f"{parts[0]}/{parts[1].removesuffix('.git')}"
    return _MANIFEST_SELF_REPOSITORY


def _iter_manifest_base_pointer_values(node: Any, *, depth: int = 0) -> Iterator[Tuple[str, Any]]:
    """Yield `(field, value)` pairs for AMBA manifest base-pointer fields outside `review` and `*_note`/`*_source`."""
    if isinstance(node, Mapping):
        for key, value in node.items():
            if depth == 0 and key in _MANIFEST_EXCLUDED_TOP_SUBTREES:
                continue
            if isinstance(key, str):
                lowered = key.lower()
                if not any(lowered.endswith(sfx) for sfx in _MANIFEST_EXCLUDED_SUFFIXES):
                    if key in _MANIFEST_BASE_POINTER_FIELDS:
                        yield key, value
            yield from _iter_manifest_base_pointer_values(value, depth=depth + 1)
    elif isinstance(node, list):
        for item in node:
            yield from _iter_manifest_base_pointer_values(item, depth=depth + 1)


def _is_shallow_or_partial_repo(repo_dir: str) -> bool:
    shallow = _run_git(repo_dir, ["rev-parse", "--is-shallow-repository"])
    if shallow.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: git rev-parse --is-shallow-repository failed "
            f"(rc={shallow.returncode}): {shallow.stderr.strip()}"
        )
    if shallow.stdout.strip().lower() == "true":
        return True
    partial = _run_git(repo_dir, ["config", "--get", "extensions.partialClone"])
    if partial.returncode not in (0, 1):
        raise RuntimeError(
            f"Fail-Closed: git config --get extensions.partialClone failed "
            f"(rc={partial.returncode}): {partial.stderr.strip()}"
        )
    if partial.returncode == 0 and partial.stdout.strip():
        return True
    promisor = _run_git(repo_dir, ["config", "--get-regexp", r"^remote\..*\.promisor$"])
    if promisor.returncode not in (0, 1):
        raise RuntimeError(
            f"Fail-Closed: git config --get-regexp promisor failed "
            f"(rc={promisor.returncode}): {promisor.stderr.strip()}"
        )
    return promisor.returncode == 0 and bool(promisor.stdout.strip())


def _is_manifest_path(path: str) -> bool:
    return path.startswith(_MANIFEST_ROOT + "/") and path.endswith("/manifest.yaml")


def _collect_touched_manifest_paths(repo_dir: str, commits: Sequence[str]) -> Set[str]:
    """Return all ``14-ai-development/work-items/.../manifest.yaml`` paths touched by ``commits``."""
    touched: Set[str] = set()
    for csha in commits:
        proc = _run_git(
            repo_dir,
            ["-c", "core.quotePath=false", "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", csha],
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Fail-Closed: git diff-tree failed scanning manifest paths for {csha[:12]} "
                f"(rc={proc.returncode}): {proc.stderr.strip()}"
            )
        for line in proc.stdout.splitlines():
            rel = line.strip()
            if _is_manifest_path(rel):
                touched.add(rel)
    return touched


def _commits_touch_paths(repo_dir: str, commits: Sequence[str], target_paths: Set[str]) -> bool:
    """Return True if any commit in `commits` modifies a path in `target_paths`."""
    if not target_paths:
        return False
    for csha in commits:
        proc = _run_git(
            repo_dir,
            ["-c", "core.quotePath=false", "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", csha],
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Fail-Closed: git diff-tree failed checking touched paths for {csha[:12]} "
                f"(rc={proc.returncode}): {proc.stderr.strip()}"
            )
        for line in proc.stdout.splitlines():
            if line.strip() in target_paths:
                return True
    return False


_MISSING_GIT_OBJECT_ERR_TOKENS = (
    "not a valid object name",
    "could not get object info",
    "bad file",
)


def _find_manifest_base_pointer_violations(
    repo_dir: str,
    head_sha: str,
    *,
    target_manifests: Optional[Set[str]] = None,
) -> Set[str]:
    """Pure read-only Git+YAML manifest base-pointer verifier (zero execution of untrusted candidate scripts)."""
    if _is_shallow_or_partial_repo(repo_dir):
        raise RuntimeError(
            "Fail-Closed: manifest base-pointer validation requires complete repository history (shallow/partial clone)"
        )
    ls_proc = _run_git(
        repo_dir,
        ["-c", "core.quotePath=false", "ls-tree", "-r", "--name-only", "-z", head_sha, "--", _MANIFEST_ROOT],
    )
    if ls_proc.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: git ls-tree failed for {head_sha[:12]} "
            f"(rc={ls_proc.returncode}): {ls_proc.stderr.strip()}"
        )
    manifests = sorted(
        path for path in ls_proc.stdout.split("\0") if path and _is_manifest_path(path)
    )
    if target_manifests is not None:
        manifests = [path for path in manifests if path in target_manifests]
    offending: Set[str] = set()
    for manifest_path in manifests:
        blob = _run_git(repo_dir, ["show", f"{head_sha}:{manifest_path}"])
        if blob.returncode != 0:
            raise RuntimeError(
                f"Fail-Closed: git show failed for {head_sha[:12]}:{manifest_path} "
                f"(rc={blob.returncode}): {blob.stderr.strip()}"
            )
        import yaml

        try:
            doc = yaml.safe_load(blob.stdout)
        except yaml.YAMLError as exc:
            raise RuntimeError(
                f"Fail-Closed: failed to parse manifest YAML {manifest_path}: {exc}"
            ) from exc
        if not isinstance(doc, Mapping):
            continue
        repo_id = _normalize_manifest_repository(doc.get("repository"))
        if repo_id.casefold() != _MANIFEST_SELF_REPOSITORY.casefold():
            continue
        for _field, value in _iter_manifest_base_pointer_values(doc):
            if not isinstance(value, str):
                continue
            declared = value.strip()
            if not _HEX40_RE.fullmatch(declared.lower()):
                continue
            sha = declared.lower()
            obj_type = _run_git(repo_dir, ["cat-file", "-t", sha])
            if obj_type.returncode != 0:
                err_lower = (obj_type.stderr or "").lower()
                if any(tok in err_lower for tok in _MISSING_GIT_OBJECT_ERR_TOKENS):
                    offending.add(manifest_path)
                    break
                raise RuntimeError(
                    f"Fail-Closed: git cat-file failed for {sha[:12]} in {manifest_path} "
                    f"(rc={obj_type.returncode}): {obj_type.stderr.strip()}"
                )
            if obj_type.stdout.strip() != "commit":
                offending.add(manifest_path)
                break
            anc = _run_git(repo_dir, ["merge-base", "--is-ancestor", sha, head_sha])
            if anc.returncode == 1:
                offending.add(manifest_path)
                break
            if anc.returncode != 0:
                raise RuntimeError(
                    f"Fail-Closed: git merge-base failed checking {sha[:12]} <= {head_sha[:12]} "
                    f"in {manifest_path} (rc={anc.returncode}): {anc.stderr.strip()}"
                )
    return offending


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
    """Pure read-only Git+YAML prescreen isolating cherry-picked PRs that break manifest base-pointer ancestry.

    Matches AMBA ``check_manifest_base_pointers.py`` POLICY rules without EVER executing
    any script from the untrusted candidate repository tree. Propagates replay errors
    Fail-Closed rather than swallowing exceptions or discarding already-isolated PRs.
    """
    if not candidates:
        return [], []
    clean_base = _require_hex40(base_sha, "base_sha")

    touched_manifests_by_pr: Dict[int, Set[str]] = {}
    for cand in candidates:
        commits, err = resolve_candidate_commits(repo_dir, cand, clean_base, exclude_refs=exclude_refs)
        if err or not commits:
            continue
        paths = _collect_touched_manifest_paths(repo_dir, commits)
        if paths:
            touched_manifests_by_pr[int(cand.pr_number)] = paths
    if not touched_manifests_by_pr:
        return list(candidates), []

    cand_by_pr = {int(c.pr_number): c for c in candidates}
    excluded_set: Set[int] = set()
    isolated_records: List[Dict[str, Any]] = []
    recorded_prs: Set[int] = set()

    surviving = list(candidates)
    passes = max(1, int(max_passes))
    for _ in range(passes):
        if not surviving:
            return [], isolated_records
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
        for item in cascade:
            pr_num = int(item["pr_number"])
            excluded_set.add(pr_num)
            if pr_num not in recorded_prs:
                recorded_prs.add(pr_num)
                isolated_records.append(item)
        surviving = replayed
        if not surviving or head_sha == clean_base:
            return surviving, isolated_records

        active_manifest_paths: Set[str] = set()
        for cand in surviving:
            active_manifest_paths.update(touched_manifests_by_pr.get(int(cand.pr_number), ()))
        if not active_manifest_paths:
            return surviving, isolated_records

        offending_paths = _find_manifest_base_pointer_violations(
            repo_dir, head_sha, target_manifests=active_manifest_paths
        )
        if not offending_paths:
            return surviving, isolated_records

        offending_prs = [
            int(cand.pr_number)
            for cand in surviving
            if touched_manifests_by_pr.get(int(cand.pr_number), set()) & offending_paths
        ]
        paths_label = ", ".join(sorted(offending_paths)[:6])
        if not offending_prs:
            raise RuntimeError(
                f"Fail-Closed: unresolved manifest base-pointer violations remain "
                f"(unmapped manifests: {paths_label})"
            )

        expanded = expand_rejected_prs_for_atomic_bundles(
            offending_prs, surviving, repo_dir=repo_dir
        )
        newly_added = [pr for pr in expanded if pr not in excluded_set]
        if not newly_added:
            raise RuntimeError(
                f"Fail-Closed: unresolved manifest base-pointer violations remain "
                f"(no newly isolatable PRs for: {paths_label})"
            )
        direct_offenders = set(offending_prs)
        offender_label = ", ".join(f"#{n}" for n in sorted(direct_offenders))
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
                else:
                    reason = (
                        f"atomic_bundle_co_isolated: forward-fix bundle partner of "
                        f"manifest-pointer-isolated PR(s) {offender_label}"
                    )
                isolated_records.append(
                    {
                        "pr_number": pr_num,
                        "sha": getattr(cand_obj, "sha", "") if cand_obj is not None else "",
                        "stage": "hygiene",
                        "reason": reason,
                    }
                )
        surviving = [c for c in surviving if int(c.pr_number) not in excluded_set]

    if not surviving:
        return [], isolated_records
    remaining_label = ", ".join(f"#{int(c.pr_number)}" for c in surviving[:8])
    raise RuntimeError(
        f"Fail-Closed: unresolved manifest base-pointer violations remain after max_passes ({passes}); "
        f"unverified surviving PR(s): {remaining_label}"
    )
