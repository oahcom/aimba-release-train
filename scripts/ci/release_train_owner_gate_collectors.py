"""Owner approval gate round context and Stage 1/Stage 2 approval collectors."""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci.release_train_drift_gate import (
        collect_git_raw_diff_entries,
        compute_owner_domain_scope_fingerprint,
    )
except ImportError:
    from release_train_drift_gate import (  # type: ignore[no-redef]
        collect_git_raw_diff_entries,
        compute_owner_domain_scope_fingerprint,
    )

try:
    from scripts.ci.release_approval_roster import map_changed_paths_to_owners
except ImportError:
    from release_approval_roster import map_changed_paths_to_owners  # type: ignore[no-redef]

try:
    from scripts.ci.release_train_owner_scope import (
        _HEX40_RE,
        _ensure_pr_commit_available,
        collect_pr_git_raw_diff_entries,
    )
except ImportError:
    from release_train_owner_scope import (  # type: ignore[no-redef]
        _HEX40_RE,
        _ensure_pr_commit_available,
        collect_pr_git_raw_diff_entries,
    )

try:
    from scripts.ci.release_train_eleven_questions import prompt_requires_eleven_questions
except ImportError:
    from release_train_eleven_questions import prompt_requires_eleven_questions  # type: ignore[no-redef]

try:
    from scripts.ci.release_approval import (
        APPROVAL_BLOCK_RE,
        block_targets_owner_sha,
        strip_non_authoritative_markdown,
    )
except ImportError:
    from release_approval import (  # type: ignore[no-redef]
        APPROVAL_BLOCK_RE,
        block_targets_owner_sha,
        strip_non_authoritative_markdown,
    )


@dataclass(frozen=True)
class OwnerGateRoundContext:
    """Immutable per-round inputs shared by Owner gate prompt builders and collectors."""

    tmpdir: Path
    main_sha: str
    staging_branch: str
    last_good_sha: str
    round_num: int
    owners_cfg: Any
    accepted: List[int]
    integrated_pr_nums: List[int]
    changed_files: List[str]
    diff_summary: str
    impacted_module_owners: List[str]
    chief_owner: str
    baseline_only: bool
    partial_batch: bool
    source_release_branch: Optional[str]
    repo: Optional[str] = None
    pr_head_shas: Mapping[int, str] = field(default_factory=dict)


def _resolve_scopeable_stage1_owner(ctx: OwnerGateRoundContext, owner_id: str) -> Optional[str]:
    """Return normalized Stage 1 owner_id when domain PR scoping applies, else None."""
    oid = str(owner_id or "").strip().upper()
    owners_cfg = ctx.owners_cfg
    if not isinstance(owners_cfg, Mapping):
        return None
    owners_map = owners_cfg.get("owners")
    if not isinstance(owners_map, Mapping) or oid not in owners_map:
        return None
    spec = owners_map[oid]
    if not isinstance(spec, Mapping):
        return None
    cfg_chief = str(owners_cfg.get("chief_owner", "A")).strip().upper()
    ctx_chief = str(ctx.chief_owner or cfg_chief).strip().upper()
    if oid in (cfg_chief, ctx_chief) or bool(spec.get("is_chief_owner")) or bool(spec.get("cross_cutting")):
        return None
    return oid


def _pr_impacts_stage1_owner(
    repo_root: Path,
    b_sha: str,
    pr_num: int,
    raw_head: Any,
    oid: str,
    owners_cfg: Mapping[str, Any],
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]],
) -> bool:
    """Return True if PR impacts `oid` or if head_sha/diff cannot be resolved (Fail-Closed)."""
    h_sha = str(raw_head or "").strip().lower()
    if not _HEX40_RE.fullmatch(h_sha) or h_sha == b_sha:
        return True
    cache_key = f"{b_sha}:{h_sha}"
    if pr_raw_diff_cache is not None and cache_key in pr_raw_diff_cache:
        pr_entries = pr_raw_diff_cache[cache_key]
    else:
        pr_entries = (
            collect_pr_git_raw_diff_entries(repo_root, b_sha, h_sha)
            if _ensure_pr_commit_available(repo_root, pr_num, h_sha)
            else None
        )
        if pr_raw_diff_cache is not None:
            pr_raw_diff_cache[cache_key] = pr_entries
    if pr_entries is None:
        return True
    matched_by_owner, _ = map_changed_paths_to_owners(sorted(pr_entries), owners_cfg)
    return bool(matched_by_owner.get(oid))


def scope_stage1_pr_numbers_for_owner(
    ctx: OwnerGateRoundContext,
    owner_id: str,
    *,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> Tuple[List[int], List[int]]:
    """Scope Stage 1 PR lists to PRs whose changed files hit `owner_id` (Fail-Closed)."""
    accepted = list(ctx.accepted)
    integrated = list(ctx.integrated_pr_nums)
    oid = _resolve_scopeable_stage1_owner(ctx, owner_id) if accepted else None
    b_sha = str(ctx.main_sha or "").strip().lower()
    repo_root = Path(ctx.tmpdir) if ctx.tmpdir is not None else None
    if oid is None or not _HEX40_RE.fullmatch(b_sha) or repo_root is None or not repo_root.is_dir() or not ctx.pr_head_shas:
        return accepted, integrated
    scoped_prs = [
        pr_num
        for pr_num in accepted
        if _pr_impacts_stage1_owner(
            repo_root, b_sha, pr_num, ctx.pr_head_shas.get(pr_num), oid, ctx.owners_cfg, pr_raw_diff_cache
        )
    ]
    if not scoped_prs:
        return accepted, integrated
    scoped_set = set(scoped_prs)
    scoped_integrated = [n for n in integrated if n in scoped_set]
    return scoped_prs, scoped_integrated


def build_round_owner_prompt(
    ctx: OwnerGateRoundContext,
    owner_id: str,
    *,
    ra_mod: Any,
    prior_module_approvals: Optional[List[Any]] = None,
    domain_scope_fingerprint: Optional[str] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> str:
    """Build a domain-scoped Owner review prompt for the current approval round."""
    scoped_pr_numbers, scoped_integrated_pr_numbers = scope_stage1_pr_numbers_for_owner(
        ctx, owner_id, pr_raw_diff_cache=pr_raw_diff_cache
    )
    kwargs: Dict[str, Any] = {
        "release_branch": ctx.staging_branch,
        "release_sha": ctx.last_good_sha,
        "base_sha": ctx.main_sha,
        "pr_numbers": scoped_pr_numbers,
        "changed_files": ctx.changed_files,
        "diff_summary": ctx.diff_summary,
        "trusted_ref": ctx.main_sha,
        "baseline_only": ctx.baseline_only,
        "partial_batch": ctx.partial_batch,
        "source_release_branch": ctx.source_release_branch,
        "integrated_pr_numbers": scoped_integrated_pr_numbers,
        "domain_scoped": True,
        "slim_prompt": True,
    }
    if len(scoped_pr_numbers) < len(ctx.accepted):
        kwargs["total_batch_pr_count"] = len(ctx.accepted)
    if prior_module_approvals is not None:
        kwargs["prior_module_approvals"] = prior_module_approvals
    if domain_scope_fingerprint is not None:
        kwargs["domain_scope_fingerprint"] = domain_scope_fingerprint
    if ctx.repo is not None:
        kwargs["repo"] = ctx.repo
    return ra_mod.build_owner_review_prompt(ctx.tmpdir, owner_id, ctx.owners_cfg, **kwargs)


def collect_pr_worker_sessions(
    approval_prs: Sequence[Any],
    *,
    review_evidence_re: re.Pattern[str],
) -> List[str]:
    """Extract non-empty worker_session IDs from PR review-evidence comments."""
    pr_worker_sessions: List[str] = []
    for pr in approval_prs:
        for cbody in pr.comments or []:
            pr_worker_sessions.extend(_extract_worker_sessions_from_comment(cbody or "", review_evidence_re))
    return pr_worker_sessions


def _extract_worker_sessions_from_comment(
    cbody: str,
    review_evidence_re: re.Pattern[str],
) -> List[str]:
    sessions: List[str] = []
    for m_ev in review_evidence_re.finditer(cbody):
        try:
            ev_obj = json.loads(m_ev.group(1))
        except json.JSONDecodeError:
            continue
        if not isinstance(ev_obj, dict):
            continue
        ws = str(ev_obj.get("worker_session") or "").strip()
        if ws:
            sessions.append(ws)
    return sessions


def _expand_approval_session_ids(approvals: Sequence[Any]) -> List[str]:
    """Collect all unique non-empty session IDs (primary + per-PR reused) across OwnerApprovals."""
    seen: List[str] = []
    for ap in approvals:
        for raw_sid in (getattr(ap, "session_id", ""), *(getattr(ap, "reused_session_ids", ()) or ())):
            sid = str(raw_sid or "").strip()
            if sid and sid not in seen:
                seen.append(sid)
    return seen


def collect_cmd_owner_approvals(
    ctx: OwnerGateRoundContext,
    *,
    chatgpt_eval_cmd: str,
    session_db: Optional[str],
    pr_worker_sessions: Sequence[str],
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    owner_max_workers: int,
    owner_retry_attempts: int,
    owner_retry_delay_seconds: float,
    fallback_eval_cmd: Optional[str],
    sleep_fn: Callable[[float], None],
    ra_mod: Any,
    dispatch_stage1_fn: Callable[..., Sequence[Tuple[str, Optional[Any], Optional[Dict[str, Any]]]]],
    eval_owner_fn: Callable[..., Tuple[Optional[Any], Optional[Dict[str, Any]]]],
    append_diag_fn: Callable[[List[Dict[str, Any]], Optional[Dict[str, Any]]], None],
    use_canonical_receipt_reuse: bool = False,
) -> List[Any]:
    """Collect Stage 1 (module owners) and Stage 2 (chief owner) approvals via chatgpt_eval_cmd."""
    if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
        raise RuntimeError("--chatgpt-eval-cmd requires a readable --session-db for Owner session provenance (Fail-Closed)")
    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = ctx.main_sha
    eval_argv = shlex.split(chatgpt_eval_cmd)
    collected: List[Any] = []
    stage1_ok = True
    raw_diff_entries = (
        collect_git_raw_diff_entries(ctx.tmpdir, ctx.main_sha, ctx.last_good_sha)
        if ctx.impacted_module_owners
        else {}
    )
    stage1_scope_fps = {
        oid: (
            None
            if raw_diff_entries is None
            else compute_owner_domain_scope_fingerprint(
                ctx.tmpdir,
                oid,
                ctx.owners_cfg,
                base_sha=ctx.main_sha,
                release_sha=ctx.last_good_sha,
                changed_files=ctx.changed_files,
                repo=ctx.repo,
                raw_diff_entries=raw_diff_entries,
            )
        )
        for oid in ctx.impacted_module_owners
    }
    pr_raw_diff_cache: Dict[str, Optional[Dict[str, Any]]] = {}
    module_prompts = [
        (
            oid,
            build_round_owner_prompt(
                ctx,
                oid,
                ra_mod=ra_mod,
                domain_scope_fingerprint=stage1_scope_fps.get(oid),
                pr_raw_diff_cache=pr_raw_diff_cache,
            ),
        )
        for oid in ctx.impacted_module_owners
    ]
    stage1_extra_kwargs: Dict[str, Any] = {}
    if ctx.pr_head_shas:
        stage1_extra_kwargs.update(
            {
                "repo_root": ctx.tmpdir,
                "owners_cfg": ctx.owners_cfg,
                "pr_head_shas": ctx.pr_head_shas,
                "expected_pr_numbers": ctx.accepted,
                "batch_raw_diff_entries": raw_diff_entries,
            }
        )
    stage1_results = dispatch_stage1_fn(
        owner_prompts=module_prompts,
        eval_argv=eval_argv,
        round_num=ctx.round_num,
        last_good_sha=ctx.last_good_sha,
        session_db=session_db,
        base_forbidden_sessions=list(pr_worker_sessions),
        verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        owner_max_workers=owner_max_workers,
        owner_retry_attempts=owner_retry_attempts,
        owner_retry_delay_seconds=owner_retry_delay_seconds,
        fallback_eval_cmd=fallback_eval_cmd,
        sleep_fn=sleep_fn,
        ra_mod=ra_mod,
        use_canonical_receipt_reuse=use_canonical_receipt_reuse,
        base_sha=ctx.main_sha,
        domain_scope_fingerprints=stage1_scope_fps,
        chief_owner=ctx.chief_owner,
        repo=ctx.repo,
        **stage1_extra_kwargs,
    )
    for _oid, parsed, diag in stage1_results:
        append_diag_fn(approval_diagnostics, diag)
        if parsed is not None:
            collected.append(parsed)
        if parsed is None or parsed.verdict != "APPROVE":
            stage1_ok = False
    if stage1_ok:
        chief_prompt = build_round_owner_prompt(
            ctx, ctx.chief_owner, ra_mod=ra_mod, prior_module_approvals=collected
        )
        parsed_chief, diag_chief = eval_owner_fn(
            eval_argv=eval_argv,
            prompt=chief_prompt,
            owner_id=ctx.chief_owner,
            stage="chief",
            round_num=ctx.round_num,
            last_good_sha=ctx.last_good_sha,
            session_db=session_db,
            forbidden_sessions=[*pr_worker_sessions, *_expand_approval_session_ids(collected)],
            verify_owner_session_fn=verify_owner_session_fn,
            find_verified_owner_session_fn=find_verified_owner_session_fn,
            owner_retry_attempts=owner_retry_attempts,
            owner_retry_delay_seconds=owner_retry_delay_seconds,
            fallback_eval_cmd=fallback_eval_cmd,
            sleep_fn=sleep_fn,
            ra_mod=ra_mod,
            use_canonical_receipt_reuse=use_canonical_receipt_reuse,
            repo=ctx.repo,
        )
        append_diag_fn(approval_diagnostics, diag_chief)
        if parsed_chief is not None:
            collected.append(parsed_chief)
    return collected


def fetch_issue_comments(gh: Any, repo: str, approval_issue: int) -> List[Dict[str, Any]]:
    """Fetch and flatten paginated GitHub issue comment objects."""
    raw_payload = json.loads(
        gh._run_with_transient_retry(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{approval_issue}/comments?per_page=100"]
        )
    )
    if not isinstance(raw_payload, list):
        return []
    comments: List[Dict[str, Any]] = []
    for item in raw_payload:
        entries = item if isinstance(item, list) else [item]
        comments.extend(c for c in entries if isinstance(c, dict))
    return comments


def _is_issue_comment_for_other_target(
    body: str,
    *,
    owner_id: str,
    last_good_sha: str,
    bug_code: str,
    ra_mod: Any = None,
) -> bool:
    """Return True when an issue comment has no authoritative approval block targeting (owner_id, last_good_sha)."""
    if bug_code == "missing_approval_block":
        return True
    strip_fn = getattr(ra_mod, "strip_non_authoritative_markdown", None) or strip_non_authoritative_markdown
    block_re = getattr(ra_mod, "APPROVAL_BLOCK_RE", None) or APPROVAL_BLOCK_RE
    target_fn = getattr(ra_mod, "block_targets_owner_sha", None) or block_targets_owner_sha
    auth_body = strip_fn(body or "")
    blocks = list(block_re.finditer(auth_body))
    if not blocks:
        return True
    return not any(
        target_fn(m.group("body"), expected_owner=owner_id, expected_sha=last_good_sha)
        for m in blocks
    )


def _parse_issue_comment_tristate(
    body: str,
    *,
    owner_id: str,
    last_good_sha: str,
    require_eq: bool,
    ra_mod: Any,
) -> Tuple[Optional[Any], str, bool]:
    """Parse one issue comment via parse_owner_approval_tristate (with legacy mock fallback)."""
    tristate_parser = getattr(ra_mod, "parse_owner_approval_tristate", None)
    if callable(tristate_parser):
        kw: Dict[str, Any] = {
            "expected_owner": owner_id,
            "expected_sha": last_good_sha,
            "require_eleven_questions": require_eq,
        }
        try:
            params = inspect.signature(tristate_parser).parameters
            if "ignore_other_target_blocks" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            ):
                kw["ignore_other_target_blocks"] = True
        except (TypeError, ValueError):
            pass
        parsed, parse_reason = tristate_parser(body, **kw)
        return parsed, parse_reason, True
    parsed, parse_reason = ra_mod.parse_owner_approval(
        body,
        expected_owner=owner_id,
        expected_sha=last_good_sha,
        require_eleven_questions=require_eq,
    )
    return parsed, parse_reason, False


def verify_issue_owner_comments(
    raw_comments: Sequence[Dict[str, Any]],
    *,
    owner_id: str,
    stage: str,
    round_num: int,
    last_good_sha: str,
    session_db: str,
    expected_prompt_sha: str,
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    approval_diagnostics: List[Dict[str, Any]],
    ra_mod: Any,
    record_diag_fn: Callable[..., None],
    expected_prompt: str = "",
) -> List[Any]:
    """Parse and SQLite-verify Owner approvals for one owner from approval_issue comments."""
    verified: List[Any] = []
    unknown_candidates: List[Any] = []
    require_eq = prompt_requires_eleven_questions(expected_prompt)
    unknown_verdict = getattr(ra_mod, "VERDICT_UNKNOWN", "UNKNOWN")
    for comment in raw_comments:
        body = str(comment.get("body") or "")
        parsed, parse_reason, is_tristate = _parse_issue_comment_tristate(
            body,
            owner_id=owner_id,
            last_good_sha=last_good_sha,
            require_eq=require_eq,
            ra_mod=ra_mod,
        )
        if parsed is None:
            continue
        if getattr(parsed, "is_bug", False) or getattr(parsed, "verdict", "") == unknown_verdict:
            bug_code = str(getattr(parsed, "bug_code", "") or "").strip()
            if not _is_issue_comment_for_other_target(
                body,
                owner_id=owner_id,
                last_good_sha=last_good_sha,
                bug_code=bug_code,
                ra_mod=ra_mod,
            ):
                record_diag_fn(
                    approval_diagnostics,
                    round_num=round_num,
                    source="approval_issue",
                    stage=stage,
                    owner=owner_id,
                    session_id=getattr(parsed, "session_id", None) or None,
                    phase="parse",
                    reason=parse_reason,
                    bug_code=bug_code or None,
                )
                unknown_candidates.append(parsed)
            continue
        ok_os, verify_reason = verify_owner_session_fn(
            Path(session_db),
            parsed.session_id,
            last_good_sha,
            expected_owner=owner_id,
            expected_approval=parsed,
            comment_body=body,
            expected_prompt_sha256=expected_prompt_sha,
        )
        if ok_os:
            verified.append(parsed)
        else:
            record_diag_fn(
                approval_diagnostics,
                round_num=round_num,
                source="approval_issue",
                stage=stage,
                owner=owner_id,
                session_id=parsed.session_id,
                phase="sqlite_verify",
                reason=verify_reason,
                bug_code="binding_protocol_error",
            )
            if is_tristate and hasattr(ra_mod, "OwnerApproval"):
                unknown_candidates.append(
                    ra_mod.OwnerApproval(
                        owner=owner_id.upper(),
                        release_sha=last_good_sha,
                        session_id=parsed.session_id,
                        verdict=unknown_verdict,
                        rejected_prs=(),
                        summary=verify_reason,
                        batch_block=False,
                        verdict_classification=getattr(ra_mod, "VERDICT_CLASSIFICATION_BUG", "bug"),
                        bug_code="binding_protocol_error",
                    )
                )
    return verified + unknown_candidates


def collect_issue_owner_approvals(
    ctx: OwnerGateRoundContext,
    *,
    gh: Any,
    repo: str,
    approval_issue: int,
    session_db: Optional[str],
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    ra_mod: Any,
    record_diag_fn: Callable[..., None],
) -> List[Any]:
    """Collect Stage 1 (module owners) and Stage 2 (chief owner) approvals from approval_issue."""
    if not session_db or not Path(session_db).is_file():
        raise RuntimeError("--approval-issue requires a readable --session-db for Owner session provenance (Fail-Closed)")
    raw_comments = fetch_issue_comments(gh, repo, approval_issue)
    collected: List[Any] = []
    stage1_backup_collected: List[Any] = []
    stage1_backup_ok = True
    pr_raw_diff_cache: Dict[str, Optional[Dict[str, Any]]] = {}
    for oid in ctx.impacted_module_owners:
        owner_prompt = build_round_owner_prompt(
            ctx, oid, ra_mod=ra_mod, pr_raw_diff_cache=pr_raw_diff_cache
        )
        expected_p_sha = hashlib.sha256(owner_prompt.encode("utf-8")).hexdigest()
        oid_approvals = verify_issue_owner_comments(
            raw_comments,
            owner_id=oid,
            stage="module",
            round_num=ctx.round_num,
            last_good_sha=ctx.last_good_sha,
            session_db=session_db,
            expected_prompt_sha=expected_p_sha,
            verify_owner_session_fn=verify_owner_session_fn,
            approval_diagnostics=approval_diagnostics,
            ra_mod=ra_mod,
            record_diag_fn=record_diag_fn,
            expected_prompt=owner_prompt,
        )
        collected.extend(oid_approvals)
        if not oid_approvals or any(ap.verdict != "APPROVE" for ap in oid_approvals):
            stage1_backup_ok = False
            continue
        seen_sids: set[str] = set()
        for ap in oid_approvals:
            if ap.session_id not in seen_sids:
                seen_sids.add(ap.session_id)
                stage1_backup_collected.append(ap)
    if stage1_backup_ok:
        chief_prompt = build_round_owner_prompt(
            ctx, ctx.chief_owner, ra_mod=ra_mod, prior_module_approvals=stage1_backup_collected
        )
        expected_chief_sha = hashlib.sha256(chief_prompt.encode("utf-8")).hexdigest()
        collected.extend(
            verify_issue_owner_comments(
                raw_comments,
                owner_id=ctx.chief_owner,
                stage="chief",
                round_num=ctx.round_num,
                last_good_sha=ctx.last_good_sha,
                session_db=session_db,
                expected_prompt_sha=expected_chief_sha,
                verify_owner_session_fn=verify_owner_session_fn,
                approval_diagnostics=approval_diagnostics,
                ra_mod=ra_mod,
                record_diag_fn=record_diag_fn,
                expected_prompt=chief_prompt,
            )
        )
    return collected
