"""Linear orchestration stages for release_train.py (Issue #10 Stage 1)."""
from __future__ import annotations

import inspect
import os
import sys
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from release_train_issue_close import make_github_issue_verifier
from release_train_signal_guard import RunCancelledError
from _release_train_turbo_runtime import UnreapedChildProcessError


@dataclass(frozen=True)
class TrainRunConfig:
    repo: str; dry_run: bool; lock_path: Path; timeout_per_pr: int; batch_size: int
    require_review_evidence: bool; chatgpt_eval_cmd: Optional[str]
    approval_issue: Optional[int]; session_db: Optional[str]; effective_max_commits: int


@dataclass(frozen=True)
class PreflightContext:
    config: TrainRunConfig; gh: Any; branch_sel: Any; target_date: date; target_now: datetime
    today_branch: str; next_branch: str; tag_base: str; today_branch_exists: bool
    sess_verifier: Optional[Callable[..., Tuple[bool, str]]]
    integration_sess_verifier: Optional[Callable[..., Tuple[bool, str]]]
    eligible: Tuple[Any, ...]; skipped: Tuple[Tuple[int, str], ...]; default_branch: str = "main"


@dataclass(frozen=True)
class IntegrationAuditContext:
    tmpdir: str; main_sha: str; integration_base_sha: str; staging_branch: str
    active_required: Sequence[str]; integrated_prs: Tuple[Any, ...]
    partial_batch: bool; integrated_commit_shas: Mapping[int, str]


@dataclass(frozen=True)
class RehearsalContext:
    last_good_sha: str; surviving_prs: Tuple[Any, ...]


@dataclass(frozen=True)
class ApprovalStageResult:
    last_good_sha: str; accepted: Tuple[int, ...]; approval_decision: Any
    approval_diagnostics: Tuple[Dict[str, Any], ...]; impacted_module_owners: Tuple[str, ...]
    chief_owner: str; already_promoted: bool; release_tag: Optional[str]
    today_branch_converged: bool = False
    issue_close_summary: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PromotionStageResult:
    promoted: bool; release_tag: Optional[str]
    today_branch_converged: bool = False
    issue_close_summary: Dict[str, Any] = field(default_factory=dict)


def branch_name_of(unlock_guard: Any) -> str:
    br = getattr(unlock_guard, "_default_branch", None)
    return br if isinstance(br, str) else "main"


def branch_kwargs_of(unlock_guard: Any) -> Dict[str, str]:
    br = branch_name_of(unlock_guard)
    return {"default_branch": br} if br != "main" else {}


def _load_pre_clone_checks(rt: Any, prof: Any, def_br: str) -> Sequence[str]:
    if prof is not None and (
        prof.required_ci.source == "inline_checks"
        or def_br != "main"
        or prof.repo.lower() != "oahcom/aimemorybrainarchitecture"
    ):
        return rt.load_required_checks(profile=prof, default_branch=def_br)
    return rt.load_required_checks() if def_br == "main" else rt.load_required_checks(default_branch=def_br)


class BranchUnlockGuard:
    def __init__(self, gh: Any, lp: Path, br: str, dt: date, dry: bool, rt: Any, *, profile: Any = None, default_branch: str = "main") -> None:
        from release_train_common import validate_git_branch_name
        self._gh, self._lp, self._br, self._dt, self._dry, self._rt = gh, lp, br, dt, dry, rt
        self._profile, self._default_branch = profile, validate_git_branch_name(default_branch)
        self.promoted = self.promotion_started = self.unlocked = False
        self.active_required: Optional[Sequence[str]] = None

    def mark_promotion_started(self) -> None:
        self.promotion_started = True

    def unlock_if_unpromoted(self, *, propagate_errors: bool = False) -> None:
        if self.unlocked or self.promoted or self.promotion_started or self._dry:
            return
        if self._rt._tx_checkpoint_path(self._lp).exists() or not self._rt._may_unlock_unpromoted_release(self._dt):
            return
        try:
            req = self.active_required if self.active_required is not None else _load_pre_clone_checks(self._rt, self._profile, self._default_branch)
            try:
                self._gh.reconcile_integration_release_protection(self._br, req, locked=False, allow_during_cleanup=True)
            except TypeError as type_exc:
                if "allow_during_cleanup" not in str(type_exc):
                    raise
                self._gh.reconcile_integration_release_protection(self._br, req, locked=False)
            self.unlocked = True
        except (Exception, RunCancelledError) as exc:
            print(f"CRITICAL: failed to unlock {self._br} during cleanup: {exc}", file=sys.stderr)
            if propagate_errors:
                self.unlocked = True
                raise


class StagingBranchGuard:
    def __init__(self, gh: Any, tmpdir: str, br: str, rt: Any) -> None:
        self._gh, self._dir, self._br, self._rt = gh, tmpdir, br, rt
        self.pushed, self.lease_sha = False, None

    def push(self) -> None:
        self.lease_sha = self._rt.push_staging_with_lease(self._gh, self._dir, self._br, self.lease_sha)
        self.pushed = True

    def cleanup(self) -> None:
        if not self.pushed or not self.lease_sha:
            return
        try:
            self._rt.delete_staging_with_lease(self._gh, self._dir, self._br, self.lease_sha, timeout=30)
        except (Exception, RunCancelledError) as exc:
            print(f"WARNING: failed to delete staging branch {self._br}: {type(exc).__name__}: {exc}", file=sys.stderr)


def _has_db(db: Optional[str]) -> bool:
    return bool(db and str(db).strip() and Path(db).is_file())


def _resolve_session_verifier(cfg: TrainRunConfig, rt: Any) -> Optional[Callable[..., Tuple[bool, str]]]:
    if cfg.require_review_evidence:
        if not cfg.session_db or not str(cfg.session_db).strip():
            raise RuntimeError("Strict release mode requires --session-db (Fail-Closed: cannot skip SQLite provenance verification)")
        db_p = Path(cfg.session_db)
        if not db_p.is_file():
            raise RuntimeError(f"Strict release mode session provenance DB missing at {db_p} (Fail-Closed)")
        return rt.make_sqlite_session_verifier(db_p, repo=cfg.repo)
    if not cfg.dry_run and (cfg.chatgpt_eval_cmd or cfg.approval_issue is not None) and not _has_db(cfg.session_db):
        raise RuntimeError("Owner approval gate requires a readable --session-db for SQLite provenance (Fail-Closed)")
    return rt.make_sqlite_session_verifier(Path(str(cfg.session_db)), repo=cfg.repo) if _has_db(cfg.session_db) else None


def _run_stage_rollover_retarget(rt: Any, gh: Any, tb: str, *, dry_run: bool) -> None:
    if (os.environ.get("AIMBA_ROLLOVER_RETARGET_DONE_BRANCH") or "").strip() == tb:
        return
    retarget_rollover_fn = getattr(rt, "retarget_rollover_open_prs", None)
    if not callable(retarget_rollover_fn) or type(gh).__module__.startswith("unittest.mock"):
        return
    try:
        rr_res = retarget_rollover_fn(gh, tb, dry_run=dry_run)
    except (InterruptedError, RunCancelledError, UnreapedChildProcessError):
        raise
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc}"
        if not any(m in err_msg for m in ("GH_TOKEN", "gh auth login", "not logged into")):
            raise RuntimeError(f"rollover_retarget_error branch={tb} error={err_msg}") from exc
        rr_res = None
    if isinstance(rr_res, dict) and rr_res.get("status") in {"partial_failure", "refused_not_ancestor", "error"}:
        raise RuntimeError(f"rollover_retarget_failed branch={tb} status={rr_res.get('status')}")


def stage_preflight_and_branch(
    cfg: TrainRunConfig, *, release_date: Optional[date], train_status: Any, release_guard: Any, rt: Any,
) -> Tuple[PreflightContext, BranchUnlockGuard]:
    gh = rt.GitHubCLI(cfg.repo, dry_run=cfg.dry_run)
    sv = _resolve_session_verifier(cfg, rt)
    rt.run_startup_preflight(
        dict(os.environ), dry_run=cfg.dry_run, chatgpt_eval_cmd=cfg.chatgpt_eval_cmd,
        verify_baseline_fn=rt._verify_baseline_digest, resolve_baseline_path_fn=rt._resolve_baseline_digest_path,
    )
    from owner_gate_state import P0_HOTFIX_LABEL, verify_trusted_p0_hotfix_actor
    from release_train_common import validate_git_branch_name
    from release_train_locking import resolve_optional_repo_profile, resolve_repo_trusted_logins
    prof = resolve_optional_repo_profile(cfg.repo)
    def_br = validate_git_branch_name(getattr(prof, "default_branch", "main"))
    sel_kw: Dict[str, Any] = {"default_branch": def_br} if def_br != "main" else {}
    sel = rt.resolve_target_release_branch(gh, release_date=release_date, now=rt.datetime.now(rt.CST), daily_release_branches_fn=rt.daily_release_branches, **sel_kw)
    td = sel.target_date
    tnow = rt.datetime.combine(td, rt.datetime.min.time(), tzinfo=rt.CST)
    tb, nb = sel.today_branch, sel.next_branch
    train_status.mark_running(today_branch=tb, next_branch=nb)
    ug = BranchUnlockGuard(gh, cfg.lock_path, tb, td, cfg.dry_run, rt, profile=prof, default_branch=def_br)
    isv = sv
    if sel.today_branch_exists:
        if not _has_db(cfg.session_db):
            raise RuntimeError("Auditing pre-integrated release commits requires --session-db; the strict 2/2 evidence gate cannot be bypassed")
        isv = rt.make_sqlite_session_verifier(Path(str(cfg.session_db)), repo=cfg.repo)
        if not cfg.dry_run:
            ug.active_required = _load_pre_clone_checks(rt, prof, def_br)
            release_guard.callback(ug.unlock_if_unpromoted)
    if sel.today_branch_exists and sel.selection_status == "today_branch" and not cfg.dry_run:
        _run_stage_rollover_retarget(rt, gh, tb, dry_run=cfg.dry_run)
    if sel.today_branch_exists:
        try:
            _list_params = inspect.signature(gh.list_ready_prs).parameters
        except (TypeError, ValueError):
            _list_params = {}
        if "include_main" in _list_params:
            prs = gh.list_ready_prs(today_branch=tb, include_main=False)
        else:
            prs = gh.list_ready_prs(today_branch=tb)
    else:
        prs = []
    thf = set()
    en, lbl, to = (prof.hotfix_priority.enabled, prof.hotfix_priority.label, prof.hotfix_priority.trusted_only) if prof else (True, P0_HOTFIX_LABEL, True)
    tl = resolve_repo_trusted_logins(cfg.repo, profile=prof)
    evf = (lambda r, n, p: gh._run_with_transient_retry(["gh", "api", f"repos/{r}/issues/{n}/events?per_page=100&page={p}"])) if hasattr(gh, "_run_with_transient_retry") else None
    for pr in (prs if en else ()):
        if lbl.strip().lower() in {str(x).strip().lower() for x in (getattr(pr, "labels", None) or ())} and (not to or verify_trusted_p0_hotfix_actor(cfg.repo, pr.number, label=lbl, trusted_logins=tl, fetch_events_fn=evf)[0]): thf.add(pr.number)
    sel_kw: Dict[str, Any] = {}
    if prof is not None and getattr(prof, "v2_ext", None) is not None and hasattr(gh, "_run_with_transient_retry"):
        try:
            from scripts.ci._single_pr_owner_gate import check_batch_pr_governance_paths
        except ImportError:
            from _single_pr_owner_gate import check_batch_pr_governance_paths  # type: ignore[no-redef]
        sel_kw["governance_path_verifier"] = lambda pr: check_batch_pr_governance_paths(gh, cfg.repo, pr, prof)
    elig, skip = rt.select_eligible_prs(
        prs,
        require_review_evidence=cfg.require_review_evidence,
        session_verifier=sv,
        require_linked_issue=(prof.merge_strategy.require_linked_issue if prof is not None else True),
        issue_verifier=make_github_issue_verifier(gh),
        repo_name=cfg.repo,
        trusted_hotfix_prs=frozenset(thf),
        allowed_base_branches=(tb,) if sel.today_branch_exists else (),
        **sel_kw,
    )
    return PreflightContext(cfg, gh, sel, td, tnow, tb, nb, rt.daily_release_tag(tnow), sel.today_branch_exists, sv, isv, tuple(elig), tuple(skip), def_br), ug


def build_dry_run_result(pf: PreflightContext, *, rt: Any) -> Dict[str, Any]:
    cfg, warns = pf.config, []
    for p in pf.eligible:
        ok, reason = rt.verify_review_evidence(p.comments, p.head_sha, session_verifier=pf.sess_verifier, pr_number=p.number, repo=cfg.repo)
        if not ok:
            warns.append({"number": p.number, "warning": reason})
    return {
        "mode": "dry_run", "repo": cfg.repo, "today_branch": pf.today_branch, "next_branch": pf.next_branch,
        "branch_selection_status": pf.branch_sel.selection_status, "carryover_from": pf.branch_sel.carryover_from,
        "tag": pf.tag_base, "batch_size": cfg.batch_size, "max_commits": cfg.effective_max_commits,
        "require_review_evidence": cfg.require_review_evidence, "scanned_bases": [pf.today_branch] if pf.today_branch_exists else [],
        "eligible_prs": [{"number": p.number, "base": p.base_branch, "title": p.title} for p in pf.eligible],
        "skipped_prs": [{"number": n, "reason": r} for n, r in pf.skipped], "review_evidence_warnings": warns,
    }


def prepare_staging_workspace(
    pf: PreflightContext, *, tmpdir: str, unlock_guard: BranchUnlockGuard, staging_guard: Any, rt: Any,
) -> Tuple[str, Sequence[str], str, StagingBranchGuard]:
    from release_train_common import validate_git_branch_name
    gh = pf.gh
    prof = getattr(unlock_guard, "_profile", None)
    def_br = validate_git_branch_name(branch_name_of(unlock_guard))
    args = ["clone", "--no-tags", "--single-branch", "--branch", def_br]
    ref = os.environ.get("AIMBA_GIT_REFERENCE_REPO", "").strip()
    if ref and Path(ref).exists():
        args.extend(["--reference-if-able", ref])
    gh._git_remote([*args, f"https://github.com/{pf.config.repo}.git", tmpdir])
    gh._run(["git", "config", "user.name", "aimba-release-train"], cwd=tmpdir)
    gh._run(["git", "config", "user.email", "release-train@aimba.local"], cwd=tmpdir)
    req = (
        rt.load_required_checks(Path(tmpdir))
        if (prof is None and def_br == "main")
        else rt.load_required_checks(Path(tmpdir), profile=prof, default_branch=def_br)
    )
    unlock_guard.active_required = req
    if def_br == "main":
        gh.reconcile_main_protection(req, locked=True)
    else:
        gh.reconcile_main_protection(req, locked=True, branch=def_br)
    main_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
    sbr = pf.today_branch.replace("release/", "release-staging/", 1)
    hygiene_mode = os.environ.get("AIMBA_STAGING_HYGIENE_MODE", "").strip().lower()
    if hygiene_mode in ("warn", "prune"):
        rt.audit_and_clean_stale_staging_branches(
            gh, repo_dir=tmpdir, active_staging_branches=(sbr,),
            delete_stale=(hygiene_mode == "prune"), now=rt.datetime.now(rt.CST),
        )
    lease = StagingBranchGuard(gh, tmpdir, sbr, rt)
    staging_guard.callback(lease.cleanup)
    return main_sha, req, sbr, lease


def stage_promotion_and_rotation(
    pf: PreflightContext, au: IntegrationAuditContext, ap: ApprovalStageResult, *,
    on_promotion_started: Callable[[], None], ejected: List[Dict[str, Any]], rt: Any,
) -> PromotionStageResult:
    if ap.already_promoted:
        return PromotionStageResult(
            True,
            ap.release_tag,
            today_branch_converged=(
                False
                if pf.branch_sel.selection_status == "branch_missing"
                else bool(ap.today_branch_converged)
            ),
            issue_close_summary=dict(ap.issue_close_summary or {}),
        )
    dec = ap.approval_decision
    if pf.config.require_review_evidence or dec is None or not dec.approved or ap.last_good_sha == au.main_sha:
        return PromotionStageResult(False, None)
    phase2_meta: Dict[str, Any] = {}
    def_br = getattr(pf, "default_branch", "main")
    p2_kw: Dict[str, Any] = {"default_branch": def_br} if def_br != "main" else {}
    tag = rt.execute_phase2_promotion_with_toctou(
        pf.gh, pf.config.repo, au.tmpdir, pf.config.lock_path, tag_base=pf.tag_base,
        today_branch=pf.today_branch, next_branch=pf.next_branch, main_sha=au.main_sha,
        last_good_sha=ap.last_good_sha, accepted=list(ap.accepted), ejected=ejected,
        skipped=list(pf.skipped), approval_decision=dec, active_required=au.active_required,
        on_promotion_started=on_promotion_started, partial_batch=au.partial_batch,
        format_release_notes_fn=rt.format_release_notes, run_phase2_promotion_fn=rt.run_phase2_promotion,
        retarget_open_prs_fn=rt.retarget_open_prs, write_tx_checkpoint_fn=rt._write_tx_checkpoint,
        clear_tx_checkpoint_fn=rt._clear_tx_checkpoint,
        phase2_meta_out=phase2_meta, **p2_kw,
    )
    return PromotionStageResult(
        True,
        tag,
        today_branch_converged=(
            False
            if pf.branch_sel.selection_status == "branch_missing"
            else bool(phase2_meta.get("today_branch_converged", False))
        ),
        issue_close_summary=dict(phase2_meta.get("issue_close_summary") or {}),
    )
