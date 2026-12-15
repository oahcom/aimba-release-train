"""Single-PR squash release mode driven by RepoProfile (Fail-Closed)."""
from __future__ import annotations

import dataclasses, fcntl, json, os, re, sqlite3, subprocess, sys, uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path: sys.path.insert(0, _CI_DIR)
_MOD = sys.modules[__name__]
for _k in ("release_train_single_pr", "scripts.ci.release_train_single_pr"): sys.modules.setdefault(_k, _MOD)

from _release_train_pr_owner_gate_gh import verify_trusted_p0_hotfix_actor
from release_train_evidence import DEFAULT_SESSION_DB, parse_strict_final_verdict
from release_train_gemini_pr_receipts import verify_gemini_pr_review_receipt
from release_train_gemini_receipts import PR_REVIEW_RECEIPTS_TABLE, _check_receipts_trust_boundary, receipts_db_path_for
from release_train_github import GitHubCLI
from release_train_locking import _open_lock_file, _reconcile_main_with_profile, _write_lock_metadata
from release_train_selection import BLOCKING_LABELS, sort_prs_with_p0_hotfix
from repo_profile import DEFAULT_REPO_PROFILES_DIR, FORBIDDEN_AUTO_MERGE_REPOS, get_repo_profile

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_BLK_LBL = frozenset(lb.strip().lower() for lb in BLOCKING_LABELS)
_GTOK = {"**/": "(?:.*/)?", "/**": "(?:/.*)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}


@dataclass(frozen=True)
class _Cand:
    number: int; head_sha: str; created_at: str; base_ref: str
    is_draft: bool; labels: frozenset[str]; mergeable: Any; mergeable_state: str


def _flatten(raw):
    d = json.loads(raw or "[]")
    if not isinstance(d, list): raise ValueError(f"Expected list, got {type(d).__name__}")
    return [x for e in d for x in (e if isinstance(e, list) else [e]) if isinstance(x, dict)]


def _match_glob(paths, globs):
    rxs = [re.compile("^" + re.sub(r"\*\*/|/\*\*|\*\*|\*|\?|.", lambda m: _GTOK.get(m.group(0), re.escape(m.group(0))), g.strip().lstrip("/").removeprefix("./")) + "$") for g in globs if g and g.strip()]
    for p in (paths if rxs else ()):
        norm = str(p or "").strip().lstrip("/").removeprefix("./")
        if any(rx.fullmatch(norm) for rx in rxs): return norm
    return None


def _norm(raw):
    num = raw.get("number")
    if isinstance(num, bool) or not isinstance(num, int) or num <= 0: return None
    b, h = (raw.get("base") if isinstance(raw.get("base"), Mapping) else {}), (raw.get("head") if isinstance(raw.get("head"), Mapping) else {})
    lbls = frozenset(s for lb in (raw.get("labels") or ()) if (s := str(lb.get("name") if isinstance(lb, Mapping) else lb).strip().lower()))
    return _Cand(num, str(h.get("sha") or raw.get("headRefOid") or "").strip().lower(), str(raw.get("created_at") or raw.get("createdAt") or "").strip(), str(b.get("ref") or raw.get("baseRefName") or "").strip(), bool(raw.get("draft") or raw.get("isDraft")), lbls, raw.get("mergeable"), str(raw.get("mergeable_state") or raw.get("mergeStateStatus") or "").strip().lower())


def _is_conflict(m, st): return m is False or (isinstance(m, str) and m.strip().upper() == "CONFLICTING") or st.strip().lower() == "dirty"
def _is_mergeable(m, st): return not _is_conflict(m, st) and (m is True or (isinstance(m, str) and m.strip().upper() == "MERGEABLE"))


def _eval_checks(runs, req):
    if not req: return True, []
    pairs, latest = {(c.context, int(c.app_id)) for c in req}, {}
    for idx, r in enumerate(runs or ()):
        app = r.get("app")
        if not isinstance(app, Mapping) or app.get("id") is None: continue
        try: pair = (str(r.get("name") or ""), int(app["id"]))
        except (TypeError, ValueError): continue
        if pair not in pairs: continue
        key = (str(r.get("created_at") or r.get("started_at") or r.get("completed_at") or ""), int(r.get("id") or 0), -idx)
        if pair not in latest or key > latest[pair][0]:
            latest[pair] = (key, str(r.get("status") or "").strip().lower(), str(r.get("conclusion") or "").strip().lower())
    bad = [f"{c.context}:{latest[p][1]}/{latest[p][2]}" if (p := (c.context, int(c.app_id))) in latest else f"{c.context}:missing" for c in req if (p := (c.context, int(c.app_id))) not in latest or latest[p][1] != "completed" or latest[p][2] != "success"]
    return (not bad), bad


def _verify_receipts(repo, pr_num, sha, needed, session_db, key_path, verify_fn):
    rounds, per_round = needed if isinstance(needed, tuple) else (needed, 1)
    if rounds <= 0 or per_round <= 0: return True, "ok"
    if not session_db or not Path(session_db).is_file(): return False, "session_db_missing"
    db_path = Path(session_db); r_db = receipts_db_path_for(db_path)
    ok_tb, tb_err = _check_receipts_trust_boundary(db_path, r_db)
    if not ok_tb: return False, tb_err
    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (PR_REVIEW_RECEIPTS_TABLE,)).fetchone() is None: return False, "gemini_receipts_table_missing"
            rows = con.execute("SELECT review_id, reviewer_slot, prompt_sha256, reply_sha256, reply FROM gemini_pr_review_receipts WHERE LOWER(repo)=LOWER(?) AND pr_number=? AND LOWER(head_sha)=LOWER(?)", (repo, pr_num, sha)).fetchall()
        finally: con.close()
    except sqlite3.Error as exc: return False, f"gemini_receipts_db_error:{exc}"
    req_total, kf, seen_sids, by_slot = rounds * per_round, (Path(key_path) if key_path else None), set(), {}
    for rid, slot, psha, rsha, rtxt in rows:
        slot_norm = str(slot or "").strip().lower()
        if not slot_norm: continue
        rec, _ = verify_fn(db_path=db_path, role=slot_norm, sid=str(rid or ""), head_sha=sha, pr_number=pr_num, repo=repo, expected_prompt_sha256=str(psha or ""), expected_reply_sha256=str(rsha or ""), inline_reply=str(rtxt or ""), strict_verdict_fn=parse_strict_final_verdict, hmac_key_file=kf)
        if rec is not None and (sid := str(rec.get("session_id") or rid or "").strip().lower()) and sid not in seen_sids: seen_sids.add(sid); by_slot.setdefault(slot_norm, set()).add(sid)
    if len(seen_sids) < req_total: return False, f"insufficient_gemini_receipts:{len(seen_sids)}/{req_total}"
    qual = sum(1 for sids in by_slot.values() if len(sids) >= rounds)
    return (True, "ok") if qual >= per_round else (False, f"insufficient_reviewer_slot_diversity:{qual}/{per_round}")


def _write_cb(cb_path, payload):
    t = Path(cb_path)
    if os.path.islink(t) or os.path.islink(t.parent): raise RuntimeError(f"symlink circuit breaker: {t}")
    t.parent.mkdir(parents=True, exist_ok=True)
    tmp = t.parent / f".{t.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.fchmod(fd, 0o600); os.write(fd, (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")); os.fsync(fd)
    except BaseException:
        os.close(fd); tmp.unlink(missing_ok=True); raise
    os.close(fd)
    if os.path.islink(t): tmp.unlink(missing_ok=True); raise RuntimeError(f"symlink circuit breaker: {t}")
    os.replace(tmp, t)
    dir_fd = os.open(str(t.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try: os.fsync(dir_fd)
    finally: os.close(dir_fd)


def _check_gates(gh, repo, pr, prof, session_db, verify_fn):
    rg = prof.review_gate
    if rg.provider == "gemini_receipts" and rg.require_review_evidence:
        ok_rec, rec_reason = _verify_receipts(repo, pr.number, pr.head_sha, (rg.clean_review_rounds, rg.reviews_per_round), session_db, rg.gemini_hmac_key_path, verify_fn)
        if not ok_rec: return False, rec_reason
    ok_ci, ci_bad = _eval_checks(gh.get_check_runs(pr.head_sha), prof.required_ci.checks)
    if not ok_ci: return False, "ci_not_green:" + ",".join(ci_bad)
    if not _is_mergeable(pr.mergeable, pr.mergeable_state):
        det = json.loads(gh._run_with_transient_retry(["gh", "api", f"repos/{repo}/pulls/{pr.number}"]) or "{}")
        live_sha = str(((det.get("head") or {}).get("sha") if isinstance(det.get("head"), Mapping) else "") or det.get("headRefOid") or "").strip().lower()
        if live_sha and live_sha != pr.head_sha: return False, "stale_head_sha"
        mv, ms = det.get("mergeable"), str(det.get("mergeable_state") or det.get("mergeStateStatus") or "").strip().lower()
        if _is_conflict(mv, ms): return False, "merge_conflict"
        if not _is_mergeable(mv, ms): return False, "mergeable_unknown"
    dp = prof.post_merge_deploy
    if dp.deploy_unit_globs or dp.lockfile_globs:
        raw_f = gh._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/pulls/{pr.number}/files?per_page=100"])
        changed = [str(e[k]).strip() for e in _flatten(raw_f) for k in ("filename", "previous_filename") if isinstance(e.get(k), str) and e[k].strip()]
        if (hit := _match_glob(changed, dp.deploy_unit_globs)) is not None: return False, f"blocked_deploy_unit_glob:{hit}"
        if (hit := _match_glob(changed, dp.lockfile_globs)) is not None: return False, f"blocked_lockfile_glob:{hit}"
    if prof.merge_strategy.max_diff_bytes is not None:
        diff_txt = gh._run_with_transient_retry(["gh", "api", "-H", "Accept: application/vnd.github.v3.diff", f"repos/{repo}/pulls/{pr.number}"])
        if (nb := len((diff_txt or "").encode("utf-8"))) > prof.merge_strategy.max_diff_bytes: return False, f"diff_too_large:{nb}>{prof.merge_strategy.max_diff_bytes}"
    return True, "ok"


def _run_deploy(repo, pr, msha, svc, cb, runner):
    cmd, rc, err = (["/usr/local/sbin/svc-deploy", svc] if os.geteuid() == 0 else ["sudo", "-n", "/usr/local/sbin/svc-deploy", svc]), 0, ""
    try:
        proc = runner(cmd) if runner is not None else subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
        rc = getattr(proc, "returncode", None)
        if rc is None: rc = 0 if proc else 1
        if rc != 0: err = str(getattr(proc, "stderr", "") or "").strip() or f"exit {rc}"
    except Exception as exc:
        rc, err = -1, f"{type(exc).__name__}: {exc}"
    if rc != 0:
        if cb: _write_cb(cb, {"repo": repo, "pr_number": pr.number, "head_sha": pr.head_sha, "merge_sha": msha, "service": svc, "returncode": rc, "error": err, "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")})
        raise RuntimeError(f"Post-merge deploy failed for {repo} PR #{pr.number} service={svc} rc={rc}: {err}")


def run_single_pr_squash(
    repo: str, *, dry_run: bool = False, lock_file: Optional[str] = None, circuit_breaker_path: Optional[str] = None,
    profiles_dir: Optional[Path] = None, session_db: Optional[str] = DEFAULT_SESSION_DB,
    github_cli_cls: Any = GitHubCLI, deploy_runner_fn: Optional[Callable[..., Any]] = None,
    fetch_events_fn: Optional[Callable[..., Any]] = None, verify_receipt_fn: Any = verify_gemini_pr_review_receipt,
) -> Dict[str, Any]:
    if repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS: raise RuntimeError(f"forbidden repo: {repo}")
    prof = get_repo_profile(repo, profiles_dir if profiles_dir is not None else DEFAULT_REPO_PROFILES_DIR)
    if prof.enabled is not True: raise RuntimeError(f"profile.enabled is false for {prof.repo}")
    if prof.merge_strategy.mode != "single_pr_squash": raise RuntimeError(f"mode is {prof.merge_strategy.mode!r} for {prof.repo}")
    cb = circuit_breaker_path or prof.post_merge_deploy.circuit_breaker_path
    if cb and os.path.lexists(cb): return {"mode": "single_pr_squash", "repo": repo, "status": "circuit_open", "circuit_breaker_path": str(cb)}

    with os.fdopen(_open_lock_file(Path(lock_file or prof.state_isolation.lock_file)), "r+", encoding="utf-8") as lf:
        try: fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: return {"mode": "single_pr_squash", "repo": repo, "status": "skipped_train_active"}
        _write_lock_metadata(lf.fileno())
        gh = github_cli_cls(repo, dry_run=dry_run)
        from gh_transient_retry import RateLimitExceededError, check_github_rate_limit_budget
        check_github_rate_limit_budget(gh._run)
        raw_prs = _flatten(gh._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/pulls?state=open&per_page=100"]))
        br_re, cands, skipped = re.compile(prof.merge_strategy.target_branch_pattern), [], []
        for raw in raw_prs:
            c = _norm(raw)
            if c is None or not br_re.search(c.base_ref): continue
            if c.is_draft: skipped.append((c.number, "draft")); continue
            if _is_conflict(c.mergeable, c.mergeable_state): skipped.append((c.number, "merge_conflict")); continue
            if (blk := sorted(c.labels & _BLK_LBL)): skipped.append((c.number, "blocking_label:" + ",".join(blk))); continue
            if not _HEX40.fullmatch(c.head_sha): skipped.append((c.number, "invalid_head_sha")); continue
            cands.append(c)

        hp, trusted_hf = prof.hotfix_priority, set()
        if hp.enabled:
            hp_lbl, trusted = hp.label.strip().lower(), frozenset(u.strip().lower() for u in prof.review_gate.trusted_logins if u.strip())
            ev_fn = fetch_events_fn or (lambda r, n, p: gh._run_with_transient_retry(["gh", "api", f"repos/{r}/issues/{n}/events?per_page=100&page={p}"]))
            for c in cands:
                if hp_lbl in c.labels and (not hp.trusted_only or verify_trusted_p0_hotfix_actor(repo, c.number, label=hp.label, trusted_logins=trusted, fetch_events_fn=ev_fn)[0]):
                    trusted_hf.add(c.number)

        sel: Optional[_Cand] = None
        for c in sort_prs_with_p0_hotfix(cands, trusted_hotfix_prs=frozenset(trusted_hf)):
            try: ok_pr, reason = _check_gates(gh, repo, c, prof, session_db, verify_receipt_fn)
            except Exception as exc:
                if isinstance(exc, RateLimitExceededError): raise
                skipped.append((c.number, f"gate_error:{type(exc).__name__}:{exc}")); continue
            if ok_pr: sel = c; break
            skipped.append((c.number, reason))

        sk_out = [{"number": n, "reason": r} for n, r in skipped]
        if sel is None: return {"mode": "single_pr_squash", "repo": repo, "status": "no_eligible_prs", "skipped_prs": sk_out}
        is_hf = sel.number in trusted_hf
        if dry_run: return {"mode": "single_pr_squash", "repo": repo, "status": "dry_run_selected", "pr_number": sel.number, "head_sha": sel.head_sha, "trusted_p0_hotfix": is_hf, "skipped_prs": sk_out}

        checks = [c.context for c in prof.required_ci.checks]
        specs = [(c.context, c.app_id) for c in prof.required_ci.checks] if prof.required_ci.source == "inline_checks" else None
        bp, merged_sha, merge_exc, relock_exc = prof.branch_protection, "", None, None
        try:
            _reconcile_main_with_profile(gh, checks, specs, dataclasses.replace(prof, branch_protection=dataclasses.replace(bp, lock_main=False)))
            try:
                m_obj = json.loads(gh._run(["gh", "api", "-X", "PUT", f"repos/{repo}/pulls/{sel.number}/merge", "--input", "-"], input_text=json.dumps({"sha": sel.head_sha, "merge_method": "squash"})) or "{}")
                if isinstance(m_obj, Mapping): merged_sha = str(m_obj.get("sha") or "").strip()
            except Exception as exc:
                try:
                    det = json.loads(gh._run_with_transient_retry(["gh", "api", f"repos/{repo}/pulls/{sel.number}"]) or "{}")
                    ms = str(det.get("merge_commit_sha") or "").strip() if isinstance(det, Mapping) and det.get("merged") is True else ""
                    if ms: merged_sha = ms
                    else: merge_exc = exc
                except Exception: merge_exc = exc
        except Exception as exc: merge_exc = exc
        finally:
            try: _reconcile_main_with_profile(gh, checks, specs, dataclasses.replace(prof, branch_protection=dataclasses.replace(bp, lock_main=True)))
            except Exception as exc: relock_exc = exc

        svc = prof.post_merge_deploy.deploy_service
        if merged_sha and svc: _run_deploy(repo, sel, merged_sha, svc, cb, deploy_runner_fn)
        if relock_exc is not None:
            if cb: _write_cb(cb, {"reason": "relock_failed", "repo": repo, "pr_number": sel.number, "head_sha": sel.head_sha, "merge_sha": merged_sha, "service": svc, "error": f"{type(relock_exc).__name__}: {relock_exc}", "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")})
            raise RuntimeError(f"Post-merge relock failed: {relock_exc}") from relock_exc
        if merge_exc is not None: raise merge_exc
        return {"mode": "single_pr_squash", "repo": repo, "status": "merged", "pr_number": sel.number, "head_sha": sel.head_sha, "merge_sha": merged_sha, "trusted_p0_hotfix": is_hf, "deploy_service": svc, "deployed": bool(svc), "skipped_prs": sk_out}
