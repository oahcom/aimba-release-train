"""Tests for ART-PR5 single_pr_squash release mode."""
from __future__ import annotations

import fcntl, json, os, sqlite3, stat, subprocess, sys
from pathlib import Path
import pytest

R = Path(__file__).resolve().parents[2]
if str(R) not in sys.path: sys.path.insert(0, str(R))
from scripts.ci import release_train as rt, release_train_receipt_ledger as gpr, release_train_single_pr as sp
from scripts.ci.repo_profile import DEFAULT_REPO_PROFILES_DIR as PDIR, get_repo_profile

CSO, CHK = "oahcom/chatgpt-session-ops", [c.context for c in get_repo_profile("oahcom/chatgpt-session-ops").required_ci.checks]


def _pd(t: Path, k: Path, cb: Path, lk: Path) -> Path:
    r = json.loads((PDIR / "oahcom__chatgpt-session-ops.json").read_text("utf-8"))
    r["review_gate"]["gemini_hmac_key_path"], r["post_merge_deploy"]["circuit_breaker_path"], r["state_isolation"]["lock_file"] = str(k), str(cb), str(lk)
    d = t / f"p-{cb.stem}"; d.mkdir(exist_ok=True); (d / "oahcom__chatgpt-session-ops.json").write_text(json.dumps(r), "utf-8"); return d


def _rec(t: Path, pr: int, sha: str, n: int) -> tuple[Path, Path]:
    k = t / "hmac.key"; k.write_bytes(b"0123456789abcdef0123456789abcdef\n"); os.chmod(k, 0o600)
    db = t / "work-items.sqlite3"
    if not db.is_file():
        con = sqlite3.connect(str(db)); con.execute("CREATE TABLE IF NOT EXISTS chatgpt_jobs (conversation_id TEXT)"); con.commit(); con.close(); os.chmod(db, 0o600)
    for i in range(n):
        gpr.record_gemini_pr_review_receipt(session_db=db, review_id=f"gemini-subagent-r{i+1}-pr{pr}", repo=CSO, pr_number=pr, head_sha=sha, reviewer_slot="reviewer_1" if i % 2 == 0 else "reviewer_2", hmac_key_file=k, prompt=f"Audit r{i+1} {CSO} PR #{pr} {sha}", reply=f"r{i+1}\nFINAL VERDICT: APPROVE\n")
    return db, k


def _runs(aid: int = 15368) -> list[dict]:
    return [{"id": i + 1, "name": c, "status": "completed", "conclusion": "success", "app": {"id": aid}, "created_at": "2026-12-15T00:00:00Z"} for i, c in enumerate(CHK)]


def _pr(n: int, sha: str, ts: str, lbs=None) -> dict:
    return {"number": n, "draft": False, "created_at": ts, "mergeable": True, "mergeable_state": "clean", "base": {"ref": "main"}, "head": {"sha": sha}, "labels": [{"name": x} for x in (lbs or [])]}


def _list_pr(n: int, sha: str, ts: str, lbs=None) -> dict:
    """Realistic GitHub GET /pulls?state=open list item (no mergeable/mergeable_state)."""
    return {"number": n, "draft": False, "created_at": ts, "base": {"ref": "main"}, "head": {"sha": sha}, "labels": [{"name": x} for x in (lbs or [])]}


def _gh(prs, *, files=None, diffs=None, checks=None, msha="f" * 40, fail_m=False, fail_ul=False, fail_rl=False, get_pr=None, derr=None, merge_resp=None):
    files, diffs, checks, derr, st = files or {}, diffs or {}, checks or {}, derr or {}, {"locks": [], "merges": [], "calls": [], "checks": [], "diffs": []}
    class GH:
        def __init__(self, r, dry_run=False): self.repo, self.dry_run = r, dry_run
        def reconcile_main_protection(self, c, **kw):
            st["locks"].append(kw.get("locked"))
            if fail_ul and not kw.get("locked"): raise RuntimeError("unlock 500")
            if fail_rl and kw.get("locked"): raise RuntimeError("relock 500")
        def get_check_runs(self, sha): st["checks"].append(sha); return checks.get(sha, _runs())
        def _run(self, args, *, input_text=None, **kw):
            j = " ".join(args)
            if "rate_limit" in j: return '{"resources":{"core":{"remaining":5000,"reset":0},"graphql":{"remaining":5000,"reset":0}}}'
            if "-X PUT" in j and "/merge" in j:
                st["merges"].append((args[-3], json.loads(input_text or "{}")))
                if fail_m: raise RuntimeError("409 merge failed")
                if merge_resp is not None: return json.dumps(merge_resp)
                return json.dumps({"merged": True, "sha": msha})
            raise AssertionError(j)
        def _run_with_transient_retry(self, args, *, input_text=None, **kw):
            st["calls"].append(list(args)); j = " ".join(args)
            if "pulls?state=open" in j: return json.dumps([prs])
            if "/files?" in j: return json.dumps([files.get(int(j.split("/pulls/")[1].split("/")[0]), [{"filename": "src/a.py"}])])
            if "v3.diff" in j:
                n = int(j.split("/pulls/")[1].split()[0]); st["diffs"].append(n)
                if n in derr: raise derr[n]
                return diffs.get(n, "+1\n")
            if "/pulls/" in j:
                n = int(j.split("/pulls/")[1].split()[0])
                if callable(get_pr):
                    return json.dumps(get_pr(n))
                if isinstance(get_pr, dict) and n in get_pr and isinstance(get_pr[n], dict):
                    return json.dumps(get_pr[n])
                return json.dumps(get_pr or {"merged": False})
            raise AssertionError(j)
    return GH, st


def test_safety_circuit_breaker_and_lock(tmp_path):
    for bad in ("oahcom/vm43-ops", "OAHCOM/VM43-OPS"):
        with pytest.raises(RuntimeError, match="forbidden repo"): sp.run_single_pr_squash(bad)
    with pytest.raises(RuntimeError, match="enabled is false"): sp.run_single_pr_squash("oahcom/aimba-release-train")
    with pytest.raises(RuntimeError, match="mode is 'daily_batch_ff'"): sp.run_single_pr_squash("oahcom/AiMemoryBrainArchitecture")
    cb = tmp_path / "cb.json"; cb.write_text('{"open": true}', "utf-8"); dep, (gh, st) = [], _gh([])
    assert sp.run_single_pr_squash(CSO, circuit_breaker_path=str(cb), github_cli_cls=gh, deploy_runner_fn=lambda c: dep.append(c)) == {"mode": "single_pr_squash", "repo": CSO, "status": "circuit_open", "promoted": False, "retry_class": "blocked_permanent", "retry_after_seconds": 300, "blocker_kind": "circuit_open", "circuit_breaker_path": str(cb)} and not st["calls"] and not st["locks"] and not dep
    cbl = tmp_path / "cb-link.json"; os.symlink(tmp_path / "missing.json", cbl)
    assert sp.run_single_pr_squash(CSO, circuit_breaker_path=str(cbl), github_cli_cls=gh)["status"] == "circuit_open" and not st["calls"]
    lk = tmp_path / "lk"
    with open(lk, "w", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert sp.run_single_pr_squash(CSO, lock_file=str(lk), circuit_breaker_path=str(tmp_path / "none"), github_cli_cls=gh) == {"mode": "single_pr_squash", "repo": CSO, "status": "skipped_train_active", "promoted": False, "retry_class": "blocked_transient", "retry_after_seconds": 60, "blocker_kind": "lock_contention"}


def test_p0_hotfix_over_160_prs_and_untrusted_demotion(tmp_path):
    sh, su, so = "a" * 40, "b" * 40, "c" * 40
    db, k = _rec(tmp_path, 999, sh, 4); _rec(tmp_path, 1, so, 4); _rec(tmp_path, 998, su, 4)
    pd = _pd(tmp_path, k, tmp_path / "cb.json", tmp_path / "lk")
    prs = [_pr(i, so if i == 1 else f"{i:040x}", f"2026-12-01T00:{i//60:02d}:{i%60:02d}Z") for i in range(1, 161)] + [_pr(999, sh, "2026-12-15T12:00:00Z", ["priority:p0-hotfix"]), _pr(998, su, "2026-12-15T11:00:00Z", ["priority:p0-hotfix"])]
    ev = []
    efn = lambda r, n, p: (ev.append(n), [{"event": "labeled", "label": {"name": "priority:p0-hotfix"}, "actor": {"login": "oahcom" if n == 999 else "stranger"}}])[1]
    gh, st = _gh(prs)
    r1 = sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh, fetch_events_fn=efn)
    assert r1["status"] == "dry_run_selected" and r1["pr_number"] == 999 and r1["trusted_p0_hotfix"] is True and set(ev) == {998, 999} and st["diffs"] == [999] and st["checks"] == [sh] and not st["locks"] and not st["merges"]
    ev.clear(); gh2, st2 = _gh([p for p in prs if p["number"] != 999])
    r2 = sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh2, fetch_events_fn=efn)
    assert r2["status"] == "dry_run_selected" and r2["pr_number"] == 1 and r2["trusted_p0_hotfix"] is False and ev == [998] and st2["diffs"] == [1]


def test_expensive_gate_rejections(tmp_path):
    shas = {n: f"{n:040x}" for n in range(1, 8)}
    db, k = _rec(tmp_path, 7, shas[7], 3)
    for n in range(1, 7): _rec(tmp_path, n, shas[n], 4)
    pd = _pd(tmp_path, k, tmp_path / "cb.json", tmp_path / "lk")
    gh, _ = _gh([_pr(n, shas[n], f"2026-12-01T00:00:0{n}Z") for n in range(1, 8)], files={2: [{"filename": "deploy/so-mcp.service"}], 3: [{"filename": "deploy/sub/so-mcp.timer"}], 4: [{"filename": "Cargo.lock"}], 5: [{"filename": "sub/uv.lock"}]}, diffs={1: "x" * 28673}, checks={shas[6]: _runs(99999)})
    res = sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh)
    rs = {x["number"]: x["reason"] for x in res["skipped_prs"]}
    assert res["status"] == "no_eligible_prs" and rs[1].startswith("diff_too_large:") and rs[2].startswith("blocked_deploy_unit_glob:") and rs[3].startswith("blocked_deploy_unit_glob:") and rs[4].startswith("blocked_lockfile_glob:") and rs[5].startswith("blocked_lockfile_glob:") and rs[6].startswith("ci_not_green:") and rs[7] == "insufficient_gemini_receipts:3/4"


def test_live_merge_relock_deploy_failure_and_cli_wiring(tmp_path, monkeypatch, capsys):
    sha, msha, cb = "d" * 40, "e" * 40, tmp_path / "circuit.json"
    db, k = _rec(tmp_path, 42, sha, 4); pd = _pd(tmp_path, k, cb, tmp_path / "lk"); cmds = []
    fdep = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 17, "", "restart failed"))[1]
    gh, st = _gh([_pr(42, sha, "2026-12-10T00:00:00Z")], msha=msha)
    with pytest.raises(RuntimeError, match="Post-merge deploy failed"): sp.run_single_pr_squash(CSO, dry_run=False, profiles_dir=pd, session_db=str(db), github_cli_cls=gh, deploy_runner_fn=fdep)
    assert st["locks"] == [False, True] and st["merges"] == [(f"repos/{CSO}/pulls/42/merge", {"sha": sha, "merge_method": "squash"})] and cmds == [["sudo", "-n", "/usr/local/sbin/svc-deploy", "so-mcp"]] and cb.is_file() and stat.S_IMODE(os.lstat(cb).st_mode) == 0o600
    pl = json.loads(cb.read_text("utf-8"))
    assert (pl["repo"], pl["pr_number"], pl["head_sha"], pl["merge_sha"], pl["service"], pl["returncode"]) == (CSO, 42, sha, msha, "so-mcp", 17) and pl["timestamp"].endswith("Z")
    cb2 = tmp_path / "cb2.json"; pd2 = _pd(tmp_path, k, cb2, tmp_path / "lk2"); gh2, st2 = _gh([_pr(42, sha, "2026-12-10T00:00:00Z")], fail_m=True); cmds.clear()
    with pytest.raises(RuntimeError, match="409 merge failed"): sp.run_single_pr_squash(CSO, dry_run=False, profiles_dir=pd2, session_db=str(db), github_cli_cls=gh2, deploy_runner_fn=fdep)
    assert st2["locks"] == [False, True] and not cmds and not cb2.exists()
    seen = []
    monkeypatch.setattr(sp, "run_single_pr_squash", lambda repo, **kw: (seen.append((repo, kw)), {"mode": "single_pr_squash", "status": "circuit_open"})[1])
    assert rt.main(["--repo", CSO, "--dry-run", "--circuit-breaker-path", "/tmp/cb.json"]) == 0 and json.loads(capsys.readouterr().out)["status"] == "circuit_open"
    assert seen[0][0] == CSO and seen[0][1]["dry_run"] is True and seen[0][1]["circuit_breaker_path"] == "/tmp/cb.json" and seen[0][1]["lock_file"] == get_repo_profile(CSO).state_isolation.lock_file


def test_r1_hardening(tmp_path, monkeypatch):
    from types import SimpleNamespace as NS
    from scripts.ci import release_train_locking as lk, release_train_stages as stg
    from scripts.ci.release_train_selection import CandidatePR as CP
    s1, s2, s3, ms, cmds = "1" * 40, "2" * 40, "3" * 40, "e" * 40, []
    ok_run = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1]
    db, k = _rec(tmp_path, 11, s2, 4); _rec(tmp_path, 12, s3, 4)
    for i in range(4): gpr.record_gemini_pr_review_receipt(session_db=db, review_id=f"gemini-r{i}-pr10", repo=CSO, pr_number=10, head_sha=s1, reviewer_slot="reviewer_1", hmac_key_file=k, prompt=f"PR review {i} {CSO} #{10} {s1}", reply="FINAL VERDICT: APPROVE\n")
    gh, st = _gh([_pr(n, s, f"2026-12-01T00:0{i}:00Z") for i, (n, s) in enumerate([(9, "9" * 40), (10, s1), (11, s2), (12, s3)])], derr={11: RuntimeError("406")})
    r1 = sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=_pd(tmp_path, k, tmp_path / "c1.json", tmp_path / "l1"), session_db=str(db), github_cli_cls=gh)
    rs = {x["number"]: x["reason"] for x in r1["skipped_prs"]}
    assert r1["pr_number"] == 12 and st["checks"] == [s2, s3] and st["diffs"] == [11, 12] and rs[9] == "insufficient_gemini_receipts:0/4" and rs[10] == "insufficient_reviewer_slot_diversity:1/2" and "406" in rs[11]
    cb2, (gh2, st2) = tmp_path / "c2.json", _gh([_pr(12, s3, "2026-12-10T00:00:00Z")], fail_m=True, fail_rl=True, get_pr={"merged": True, "merge_commit_sha": ms, "head": {"sha": s3}, "base": {"ref": "main"}})
    with pytest.raises(RuntimeError, match="relock failed"): sp.run_single_pr_squash(CSO, profiles_dir=_pd(tmp_path, k, cb2, tmp_path / "l2"), session_db=str(db), github_cli_cls=gh2, deploy_runner_fn=ok_run)
    assert st2["locks"] == [False, True] and len(st2["merges"]) == 1 and cmds == [["sudo", "-n", "/usr/local/sbin/svc-deploy", "so-mcp"]] and stat.S_IMODE(os.lstat(cb2).st_mode) == 0o600 and json.loads(cb2.read_text("utf-8"))["reason"] == "relock_failed"
    cmds.clear(); monkeypatch.setattr(os, "geteuid", lambda: 0); sp._run_deploy(CSO, sp._Cand(12, s3, "", "main", False, frozenset(), True, "clean"), ms, "so-mcp", None, ok_run); assert cmds == [["/usr/local/sbin/svc-deploy", "so-mcp"]]
    v, ar = "oahcom/vm43-ops", "oahcom/AiMemoryBrainArchitecture"
    assert rt.main(["--repo", v, "--dry-run"]) == 1 and rt.main(["--repo", v.upper(), "--revert-tag", "v2026.12.15"]) == 1
    with pytest.raises(RuntimeError, match="forbidden"): rt.run_release_train(v, dry_run=True)
    with pytest.raises(RuntimeError, match="forbidden"): rt.emergency_revert_tag(v, "v2026.12.15")
    amba, fc, lc, ev, skw, nop = get_repo_profile(ar), [], [], [], {}, lambda *a, **kw: None
    lk._reconcile_main_with_profile(NS(reconcile_main_protection=lambda c, *, required_linear_history=None, **kw: fc.append((kw["locked"], required_linear_history, kw["required_conversation_resolution"]))), ["c1"], None, amba)
    lk._reconcile_main_with_profile(NS(reconcile_main_protection=lambda c, *, locked=True: lc.append(locked)), ["c1"], None, amba); assert fc == [(True, False, False)] and lc == [True]
    gh3 = lambda r, dry_run=False: NS(list_ready_prs=lambda today_branch=None: [CP(1, "n", s1, "2026-12-01", False, []), CP(2, "h", s2, "2026-12-02", False, ["priority:p0-hotfix"])], _run_with_transient_retry=lambda a, **kw: (ev.append(a), '[{"event":"labeled","label":{"name":"priority:p0-hotfix"},"actor":{"login":"oahcom0831-design"}}]')[1])
    sel = NS(target_date=rt.date(2026, 12, 15), today_branch="release/2026-12-15", next_branch="release/2026-12-16", today_branch_exists=False, selection_status="branch_missing")
    stg.stage_preflight_and_branch(stg.TrainRunConfig(ar, True, tmp_path / "l", 60, 4, False, None, None, None, 10), release_date=None, train_status=NS(mark_running=nop), release_guard=None, rt=NS(GitHubCLI=gh3, run_startup_preflight=nop, _verify_baseline_digest=None, _resolve_baseline_digest_path=None, resolve_target_release_branch=lambda *a, **kw: sel, datetime=rt.datetime, CST=rt.CST, daily_release_branches=rt.daily_release_branches, daily_release_tag=rt.daily_release_tag, select_eligible_prs=lambda prs, **kw: (skw.update(kw), ([], []))[1]))
    assert len(ev) == 1 and "/issues/2/events" in ev[0][-1] and skw["trusted_hotfix_prs"] == frozenset({2})


@pytest.mark.parametrize(
    "bad_resp",
    [
        {},
        {"merged": False, "sha": ""},
        {"merged": True, "sha": "not-a-valid-hex-sha"},
        {"merged": True, "sha": "z" * 40},
    ],
)
def test_r2_malformed_merge_response_reconciles_via_get_pr(tmp_path, bad_resp):
    sha, msha = "a" * 40, "b" * 40
    db, k = _rec(tmp_path, 50, sha, 4)

    # Case 1: GET /pulls/{n} confirms merged with valid 40-hex SHA -> deploys and returns merged.
    cmds = []
    ok_run = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1]
    cb1 = tmp_path / "cb_ok.json"
    gh1, st1 = _gh(
        [_pr(50, sha, "2026-12-10T00:00:00Z")],
        merge_resp=bad_resp,
        get_pr={"merged": True, "merge_commit_sha": msha, "head": {"sha": sha}, "base": {"ref": "main"}},
    )
    res = sp.run_single_pr_squash(
        CSO,
        profiles_dir=_pd(tmp_path, k, cb1, tmp_path / "lk_ok"),
        session_db=str(db),
        github_cli_cls=gh1,
        deploy_runner_fn=ok_run,
    )
    assert res["status"] == "merged" and res["merge_sha"] == msha and res["deployed"] is True
    assert st1["locks"] == [False, True]
    assert any(f"repos/{CSO}/pulls/50" in " ".join(c) for c in st1["calls"])
    assert cmds == [["sudo", "-n", "/usr/local/sbin/svc-deploy", "so-mcp"]]
    assert not cb1.exists()

    # Case 2: GET /pulls/{n} shows not merged (or invalid merge_commit_sha) -> raises, never deploys or returns merged.
    for fallback_pr in ({"merged": False}, {"merged": True, "merge_commit_sha": "bad-sha"}):
        cmds.clear()
        cb2 = tmp_path / f"cb_fail_{fallback_pr['merged']}.json"
        gh2, st2 = _gh(
            [_pr(50, sha, "2026-12-10T00:00:00Z")],
            merge_resp=bad_resp,
            get_pr=fallback_pr,
        )
        with pytest.raises(RuntimeError, match="Malformed merge response"):
            sp.run_single_pr_squash(
                CSO,
                profiles_dir=_pd(tmp_path, k, cb2, tmp_path / f"lk_fail_{fallback_pr['merged']}"),
                session_db=str(db),
                github_cli_cls=gh2,
                deploy_runner_fn=ok_run,
            )
        assert st2["locks"] == [False, True]
        assert not cmds
        assert not cb2.exists()


def test_r2_relock_and_deploy_dual_failure_records_both_and_raises_aggregated(tmp_path):
    sha, msha = "c" * 40, "d" * 40
    db, k = _rec(tmp_path, 51, sha, 4)
    cb = tmp_path / "cb_dual.json"
    gh, st = _gh([_pr(51, sha, "2026-12-10T00:00:00Z")], msha=msha, fail_rl=True)
    fdep = lambda c: subprocess.CompletedProcess(c, 23, "", "systemd timeout")

    with pytest.raises(RuntimeError, match=r"Post-merge deploy and relock failed.*systemd timeout.*relock 500"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_dual"),
            session_db=str(db),
            github_cli_cls=gh,
            deploy_runner_fn=fdep,
        )
    assert st["locks"] == [False, True]
    assert cb.is_file() and stat.S_IMODE(os.lstat(cb).st_mode) == 0o600
    pl = json.loads(cb.read_text("utf-8"))
    assert pl["reason"] == "relock_and_deploy_failed"
    assert "relock 500" in pl["relock_error"]
    assert "systemd timeout" in pl["deploy_error"]


def test_r2_unlock_failure_attempts_idempotent_relock_and_never_merges(tmp_path):
    sha = "e" * 40
    db, k = _rec(tmp_path, 52, sha, 4)
    cmds = []
    ok_run = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1]

    # Case 1: unlock fails (e.g., timeout after server-side unlock), relock succeeds idempotently.
    cb_ok = tmp_path / "cb_unlock_ok.json"
    gh_ok, st_ok = _gh([_pr(52, sha, "2026-12-10T00:00:00Z")], fail_ul=True, fail_rl=False)
    with pytest.raises(RuntimeError, match="unlock 500"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb_ok, tmp_path / "lk_unlock_ok"),
            session_db=str(db),
            github_cli_cls=gh_ok,
            deploy_runner_fn=ok_run,
        )
    assert st_ok["locks"] == [False, True]
    assert not st_ok["merges"]
    assert not cmds
    assert not cb_ok.exists()

    # Case 2: unlock fails AND idempotent relock also fails -> circuit breaker written, both errors preserved.
    cb = tmp_path / "cb_unlock.json"
    gh, st = _gh([_pr(52, sha, "2026-12-10T00:00:00Z")], fail_ul=True, fail_rl=True)
    with pytest.raises(RuntimeError, match=r"Merge and post-merge relock failed.*unlock 500.*relock 500"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_unlock"),
            session_db=str(db),
            github_cli_cls=gh,
            deploy_runner_fn=ok_run,
        )
    assert st["locks"] == [False, True]
    assert not st["merges"]
    assert not cmds
    assert cb.is_file()
    assert json.loads(cb.read_text("utf-8"))["reason"] == "merge_and_relock_failed"


def test_r2_daily_batch_ff_disabled_profile_fail_closed(monkeypatch):
    import dataclasses

    disabled_amba = dataclasses.replace(
        get_repo_profile("oahcom/AiMemoryBrainArchitecture"),
        enabled=False,
    )
    monkeypatch.setattr(rt, "resolve_optional_repo_profile", lambda repo: disabled_amba)
    with pytest.raises(RuntimeError, match="repo profile disabled"):
        rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture", "--dry-run"])
    with pytest.raises(RuntimeError, match="repo profile disabled"):
        rt.run_release_train("oahcom/AiMemoryBrainArchitecture", dry_run=True)


def test_r3_p1_4_pull_detail_reconciliation_without_list_mergeable(tmp_path):
    s1, s2, s3, s4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
    db, k = _rec(tmp_path, 101, s1, 4)
    for n, s in ((102, s2), (103, s3), (104, s4)):
        _rec(tmp_path, n, s, 4)
    pd = _pd(tmp_path, k, tmp_path / "cb_p14.json", tmp_path / "lk_p14")
    prs = [
        _list_pr(101, s1, "2026-12-01T00:01:00Z"),
        _list_pr(102, s2, "2026-12-01T00:02:00Z"),
        _list_pr(103, s3, "2026-12-01T00:03:00Z"),
        _list_pr(104, s4, "2026-12-01T00:04:00Z"),
    ]
    details = {
        101: {"head": {"sha": "9" * 40}, "mergeable": True, "mergeable_state": "clean"},
        102: {"head": {"sha": s2}, "mergeable": False, "mergeable_state": "dirty"},
        103: {"head": {"sha": s3}, "mergeable": None, "mergeable_state": "unknown"},
        104: {"head": {"sha": s4}, "mergeable": True, "mergeable_state": "clean"},
    }
    gh, st = _gh(prs, get_pr=details)
    res = sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh)
    rs = {x["number"]: x["reason"] for x in res["skipped_prs"]}
    assert res["status"] == "dry_run_selected" and res["pr_number"] == 104
    assert rs[101] == "stale_head_sha"
    assert rs[102] == "merge_conflict"
    assert rs[103] == "mergeable_unknown"
    for n in (101, 102, 103, 104):
        assert any(c[-1] == f"repos/{CSO}/pulls/{n}" for c in st["calls"])


def test_r3_p1_1_owner_gate_reads_trusted_logins_from_repo_profile(monkeypatch):
    from scripts.ci import pr_owner_gate as gate

    monkeypatch.setenv("AIMBA_OWNER_GATE_TRUSTED_LOGINS", "env-trusted-bot, Second-Env-User")
    seen_logins: list[frozenset[str]] = []
    prs = [
        {"number": 201, "title": "regular", "headRefOid": "a" * 40, "headRefName": "feat/regular", "baseRefName": "release/2026-12-15", "isDraft": False, "author": {"login": "contributor"}, "labels": [{"name": "ready-for-release"}]},
        {"number": 202, "title": "hotfix", "headRefOid": "b" * 40, "headRefName": "hotfix/p0", "baseRefName": "release/2026-12-15", "isDraft": False, "author": {"login": "contributor"}, "labels": [{"name": "priority:p0-hotfix"}]},
        {"number": 203, "title": "sync-bot-1", "headRefOid": "c" * 40, "headRefName": "sync/main-to-release-2026-12-15", "baseRefName": "release/2026-12-15", "isCrossRepository": False, "isDraft": False, "author": {"login": "aimba-release-train"}, "labels": []},
        {"number": 204, "title": "sync-bot-2", "headRefOid": "d" * 40, "headRefName": "sync/main-to-release-2026-12-15", "baseRefName": "release/2026-12-15", "isCrossRepository": False, "isDraft": False, "author": {"login": "github-actions[bot]"}, "labels": []},
    ]
    dispatched: list[int] = []

    def _hv(repo: str, pr_num: int, label: str, logins: frozenset[str]) -> tuple[bool, str]:
        seen_logins.append(logins)
        return ("oahcom0831-design" in logins), "ok"

    actions = gate.scan_release_prs_for_owner_gate(
        "oahcom/AiMemoryBrainArchitecture",
        active_release_branch="release/2026-12-15",
        trusted_logins=None,
        max_prs_per_cycle=1,
        max_concurrent_prs=1,
        list_prs_fn=lambda _r, _b: list(prs),
        get_comments_fn=lambda _r, _n: [],
        run_owner_review_fn=lambda _r, pr, **_k: (dispatched.append(int(pr["number"])), gate.OwnerReviewOutcome("passed", "ok"))[1],
        post_comment_fn=lambda *_a: None,
        rerun_pr_gate_fn=lambda *_a, **_k: 0,
        hotfix_verifier_fn=_hv,
    )
    assert seen_logins
    trusted = seen_logins[0]
    assert "oahcom0831-design" in trusted
    assert {"aimba-release-train", "github-actions[bot]"} <= trusted
    assert {"env-trusted-bot", "second-env-user"} <= trusted
    assert not gate.is_eligible_release_pr(prs[2], active_release_branch="release/2026-12-15", trusted_logins=trusted)
    assert not gate.is_eligible_release_pr(prs[3], active_release_branch="release/2026-12-15", trusted_logins=trusted)
    assert [a.pr_number for a in actions] == [202]
    assert dispatched == [202]

    seen_override: list[frozenset[str]] = []
    gate.scan_release_prs_for_owner_gate(
        "oahcom/AiMemoryBrainArchitecture",
        active_release_branch="release/2026-12-15",
        trusted_logins=["custom-user"],
        max_prs_per_cycle=1,
        max_concurrent_prs=1,
        list_prs_fn=lambda _r, _b: [prs[1]],
        get_comments_fn=lambda _r, _n: [],
        run_owner_review_fn=lambda _r, _pr, **_k: gate.OwnerReviewOutcome("passed", "ok"),
        post_comment_fn=lambda *_a: None,
        rerun_pr_gate_fn=lambda *_a, **_k: 0,
        hotfix_verifier_fn=lambda _r, _n, _l, logins: (seen_override.append(logins), (True, "ok"))[1],
    )
    assert seen_override == [frozenset({"custom-user"})]


def test_r3_p1_2_single_pr_squash_structured_exit_codes_and_train_guard(monkeypatch, capsys):
    from gh_transient_retry import RateLimitExceededError

    with pytest.raises(RuntimeError, match="single_pr_squash"):
        rt.run_release_train(CSO, dry_run=True)

    def _raise_rl(*a, **kw):
        raise RateLimitExceededError(
            "rate limit exceeded",
            resource="core",
            remaining=0,
            reset_epoch=1700000000,
            wait_seconds=60.0,
            max_wait_seconds=30.0,
        )

    monkeypatch.setattr(sp, "run_single_pr_squash", _raise_rl)
    assert rt.main(["--repo", CSO, "--dry-run"]) == rt.BLOCKED_EXIT_CODE == 2
    rl_out = json.loads(capsys.readouterr().out)
    assert rl_out["status"] == "blocked" and rl_out["blocked"] is True and rl_out["error_type"] == "RateLimitExceededError"

    def _raise_cancel(*a, **kw):
        raise rt.RunCancelledError("SIGTERM received")

    monkeypatch.setattr(sp, "run_single_pr_squash", _raise_cancel)
    assert rt.main(["--repo", CSO, "--dry-run"]) == rt.CANCELLED_EXIT_CODE == 143
    cancel_out = json.loads(capsys.readouterr().out)
    assert cancel_out["status"] == "cancelled"


def test_r3_p1_3_single_pr_requires_nonempty_inline_checks_and_locking_uses_forbidden_set(tmp_path, monkeypatch):
    import dataclasses
    from scripts.ci import release_train_locking as lk, repo_profile as rp_mod

    raw_base = json.loads((PDIR / "oahcom__chatgpt-session-ops.json").read_text("utf-8"))
    raw_empty = json.loads(json.dumps(raw_base))
    raw_empty["required_ci"]["checks"] = []
    with pytest.raises(rp_mod.RepoProfileError, match="must be non-empty|single_pr_squash requires"):
        rp_mod.validate_repo_profile_dict(raw_empty, source="test-empty")

    raw_file = json.loads(json.dumps(raw_base))
    raw_file["required_ci"] = {"source": "repo_origin_main_file", "file_path": "ci.json", "checks": []}
    with pytest.raises(rp_mod.RepoProfileError, match="single_pr_squash requires"):
        rp_mod.validate_repo_profile_dict(raw_file, source="test-file")

    bad_prof = dataclasses.replace(
        get_repo_profile(CSO),
        required_ci=rp_mod.RequiredCI(source="inline_checks", file_path=None, checks=()),
    )
    monkeypatch.setattr(sp, "get_repo_profile", lambda repo, *a, **kw: bad_prof)
    with pytest.raises(RuntimeError, match="single_pr_squash requires required_ci.source='inline_checks'"):
        sp.run_single_pr_squash(CSO, dry_run=True)

    monkeypatch.setattr(lk, "FORBIDDEN_AUTO_MERGE_REPOS", frozenset({"oahcom/vm43-ops", "oahcom/custom-forbidden"}))
    with pytest.raises(RuntimeError, match="Refusing --ensure-locks for oahcom/custom-forbidden"):
        lk._ensure_branch_locks_impl(
            "oahcom/custom-forbidden",
            github_cli_cls=object,
            load_required_checks_fn=lambda: [],
            daily_release_branches_fn=lambda *a: ("release/2026-12-15", "release/2026-12-16"),
            daily_release_tag_fn=lambda *a: "v2026.12.15",
        )


def test_stage_preflight_unions_profile_trusted_logins_with_defaults_and_env(monkeypatch):
    from datetime import date, datetime
    from types import SimpleNamespace
    from scripts.ci import owner_gate_state as og_state, release_train_stages as stg

    monkeypatch.setenv("AIMBA_OWNER_GATE_TRUSTED_LOGINS", "env-stage-bot")
    seen_trusted: list[frozenset[str]] = []

    def _fake_verify(repo, pr_num, *, label, trusted_logins, fetch_events_fn=None):
        seen_trusted.append(frozenset(trusted_logins))
        return True, "ok"

    monkeypatch.setattr(og_state, "verify_trusted_p0_hotfix_actor", _fake_verify)
    pr = SimpleNamespace(number=77, labels=("priority:p0-hotfix",))

    class _FakeGH:
        def __init__(self, repo, dry_run=False):
            self.repo = repo

        def list_ready_prs(self, today_branch=None):
            return [pr]

    captured_hotfix: list[frozenset[int]] = []
    fake_rt = SimpleNamespace(
        GitHubCLI=_FakeGH,
        make_sqlite_session_verifier=lambda *_a, **_k: None,
        run_startup_preflight=lambda *_a, **_k: None,
        _verify_baseline_digest=lambda *_a, **_k: None,
        _resolve_baseline_digest_path=lambda *_a, **_k: None,
        resolve_target_release_branch=lambda *_a, **_k: SimpleNamespace(
            target_date=date(2026, 12, 16),
            today_branch="release/2026-12-16",
            next_branch="release/2026-12-17",
            today_branch_exists=False,
            selection_status="new_branch",
        ),
        datetime=datetime,
        CST=None,
        daily_release_branches=lambda *_a, **_k: (),
        daily_release_tag=lambda *_a, **_k: "v2026.12.16",
        select_eligible_prs=lambda prs, **kw: (captured_hotfix.append(kw["trusted_hotfix_prs"]), (prs, []))[1],
    )
    cfg = stg.TrainRunConfig(
        repo="oahcom/AiMemoryBrainArchitecture",
        dry_run=True,
        lock_path=Path("/tmp/test.lock"),
        timeout_per_pr=60,
        batch_size=1,
        require_review_evidence=False,
        chatgpt_eval_cmd=None,
        approval_issue=None,
        session_db=None,
        effective_max_commits=1,
    )
    status = SimpleNamespace(mark_running=lambda **_k: None)
    guard = SimpleNamespace(callback=lambda *_a: None)
    stg.stage_preflight_and_branch(cfg, release_date=date(2026, 12, 16), train_status=status, release_guard=guard, rt=fake_rt)
    assert seen_trusted and {"oahcom", "oahcom0831-design", "aimba-release-train", "github-actions[bot]", "env-stage-bot"} <= seen_trusted[0]
    assert captured_hotfix == [frozenset({77})]


def test_owner_gate_forwards_profile_hotfix_enabled_and_label(monkeypatch):
    import dataclasses
    from scripts.ci import pr_owner_gate as gate, release_train_locking as lk

    base_prof = get_repo_profile("oahcom/AiMemoryBrainArchitecture")
    prs = [
        {"number": 301, "title": "regular", "headRefOid": "a" * 40, "headRefName": "feat/a", "baseRefName": "release/2026-12-16", "isDraft": False, "author": {"login": "u"}, "labels": [{"name": "ready-for-release"}]},
        {"number": 302, "title": "custom-hf", "headRefOid": "b" * 40, "headRefName": "hotfix/b", "baseRefName": "release/2026-12-16", "isDraft": False, "author": {"login": "u"}, "labels": [{"name": "urgent:hotfix"}]},
        {"number": 303, "title": "default-hf", "headRefOid": "c" * 40, "headRefName": "hotfix/c", "baseRefName": "release/2026-12-16", "isDraft": False, "author": {"login": "u"}, "labels": [{"name": "priority:p0-hotfix"}]},
    ]
    seen_labels: list[tuple[int, str]] = []
    custom_prof = dataclasses.replace(base_prof, hotfix_priority=dataclasses.replace(base_prof.hotfix_priority, enabled=True, label="urgent:hotfix"))
    monkeypatch.setattr(lk, "resolve_optional_repo_profile", lambda _r: custom_prof)
    actions = gate.scan_release_prs_for_owner_gate(
        "oahcom/AiMemoryBrainArchitecture",
        active_release_branch="release/2026-12-16",
        max_prs_per_cycle=1,
        max_concurrent_prs=1,
        list_prs_fn=lambda _r, _b: prs,
        get_comments_fn=lambda _r, _n: [],
        run_owner_review_fn=lambda _r, _pr, **_k: gate.OwnerReviewOutcome("passed", "ok"),
        post_comment_fn=lambda *_a: None,
        rerun_pr_gate_fn=lambda *_a, **_k: 0,
        hotfix_verifier_fn=lambda _r, n, lbl, _l: (seen_labels.append((n, lbl)), (True, "ok"))[1],
    )
    assert [a.pr_number for a in actions] == [302]
    assert seen_labels == [(302, "urgent:hotfix")]

    seen_disabled: list[int] = []
    disabled_prof = dataclasses.replace(base_prof, hotfix_priority=dataclasses.replace(base_prof.hotfix_priority, enabled=False))
    monkeypatch.setattr(lk, "resolve_optional_repo_profile", lambda _r: disabled_prof)
    actions_off = gate.scan_release_prs_for_owner_gate(
        "oahcom/AiMemoryBrainArchitecture",
        active_release_branch="release/2026-12-16",
        max_prs_per_cycle=1,
        max_concurrent_prs=1,
        list_prs_fn=lambda _r, _b: prs,
        get_comments_fn=lambda _r, _n: [],
        run_owner_review_fn=lambda _r, _pr, **_k: gate.OwnerReviewOutcome("passed", "ok"),
        post_comment_fn=lambda *_a: None,
        rerun_pr_gate_fn=lambda *_a, **_k: 0,
        hotfix_verifier_fn=lambda _r, n, _lbl, _l: (seen_disabled.append(n), (True, "ok"))[1],
    )
    assert [a.pr_number for a in actions_off] == [301]
    assert seen_disabled == []


def test_single_pr_squash_runtime_fail_closed_invariants(monkeypatch):
    import dataclasses
    from scripts.ci import repo_profile as rp_mod

    assert sp._verify_receipts(CSO, 1, "a" * 40, (0, 2), None, None, lambda **_k: (None, "")) == (False, "invalid_review_threshold:0x2")
    assert sp._verify_receipts(CSO, 1, "a" * 40, (2, 0), None, None, lambda **_k: (None, "")) == (False, "invalid_review_threshold:2x0")

    base = get_repo_profile(CSO)
    bad_profiles = [
        dataclasses.replace(base, review_gate=dataclasses.replace(base.review_gate, provider="owner_gate_and_review_evidence")),
        dataclasses.replace(base, review_gate=dataclasses.replace(base.review_gate, clean_review_rounds=0)),
        dataclasses.replace(base, review_gate=dataclasses.replace(base.review_gate, reviews_per_round=0)),
        dataclasses.replace(base, review_gate=dataclasses.replace(base.review_gate, require_review_evidence=False)),
        dataclasses.replace(base, merge_strategy=dataclasses.replace(base.merge_strategy, require_linked_issue=True)),
    ]
    cand = sp._Cand(1, "a" * 40, "", "main", False, frozenset(), True, "clean")
    for bad in bad_profiles:
        with pytest.raises(sp.RepoProfileError):
            sp._check_gates(object(), CSO, cand, bad, None, lambda **_k: (None, ""))
        monkeypatch.setattr(sp, "get_repo_profile", lambda _r, *_a, _b=bad, **_k: _b)
        with pytest.raises(RuntimeError, match="single_pr_squash"):
            sp.run_single_pr_squash(CSO, dry_run=True)


@pytest.mark.parametrize(
    "fallback_pr",
    [
        {"merged": True, "merge_commit_sha": "f" * 40, "head": {"sha": "9" * 40}},
        {"merged": True, "merge_commit_sha": "f" * 40},
        {"merged": True, "merge_commit_sha": "f" * 40, "head": "not-a-mapping"},
    ],
)
def test_put_merge_exception_fallback_rejects_mismatched_or_missing_head_sha(tmp_path, fallback_pr):
    sha = "a" * 40
    db, k = _rec(tmp_path, 70, sha, 4)
    cb = tmp_path / "cb_head_mismatch.json"
    cmds = []
    ok_run = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1]
    gh, st = _gh(
        [_pr(70, sha, "2026-12-10T00:00:00Z")],
        fail_m=True,
        get_pr=fallback_pr,
    )
    with pytest.raises(RuntimeError, match="409 merge failed"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_head_mismatch"),
            session_db=str(db),
            github_cli_cls=gh,
            deploy_runner_fn=ok_run,
        )
    assert st["locks"] == [False, True]
    assert not cmds
    assert not cb.exists()


def test_single_pr_squash_return_contract_matches_turbo_retry_fields(tmp_path):
    from scripts.ci._release_train_turbo_helpers import (
        classify_retry_outcome_impl,
        resolve_parsed_retry_fields,
    )
    from scripts.ci.release_train_turbo import VALID_RETRY_CLASSES

    sha, msha = "a" * 40, "b" * 40
    db, k = _rec(tmp_path, 80, sha, 4)
    ok_run = lambda c: subprocess.CompletedProcess(c, 0, "", "")

    # 1. merged
    gh_merged, _ = _gh([_pr(80, sha, "2026-12-10T00:00:00Z")], msha=msha)
    res_merged = sp.run_single_pr_squash(
        CSO,
        profiles_dir=_pd(tmp_path, k, tmp_path / "cb_m.json", tmp_path / "lk_m"),
        session_db=str(db),
        github_cli_cls=gh_merged,
        deploy_runner_fn=ok_run,
    )

    # 2. circuit_open
    cb_open = tmp_path / "cb_open.json"
    cb_open.write_text('{"open": true}', encoding="utf-8")
    gh_idle, _ = _gh([])
    res_cb = sp.run_single_pr_squash(
        CSO,
        circuit_breaker_path=str(cb_open),
        github_cli_cls=gh_idle,
    )

    # 3. lock contention (BlockingIOError)
    lk_busy = tmp_path / "lk_busy"
    with open(lk_busy, "w", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        res_lock = sp.run_single_pr_squash(
            CSO,
            lock_file=str(lk_busy),
            circuit_breaker_path=str(tmp_path / "no_cb.json"),
            github_cli_cls=gh_idle,
        )

    # 4. no_eligible_prs (idle)
    res_none = sp.run_single_pr_squash(
        CSO,
        profiles_dir=_pd(tmp_path, k, tmp_path / "cb_none.json", tmp_path / "lk_none"),
        session_db=str(db),
        github_cli_cls=gh_idle,
    )

    # 5. dry_run_selected (idle)
    gh_dry, _ = _gh([_pr(80, sha, "2026-12-10T00:00:00Z")])
    res_dry = sp.run_single_pr_squash(
        CSO,
        dry_run=True,
        profiles_dir=_pd(tmp_path, k, tmp_path / "cb_dry.json", tmp_path / "lk_dry"),
        session_db=str(db),
        github_cli_cls=gh_dry,
    )

    cases = [
        (res_merged, "merged", True, ("progress", 0, "none")),
        (res_cb, "circuit_open", False, ("blocked_permanent", 300, "circuit_open")),
        (res_lock, "skipped_train_active", False, ("blocked_transient", 60, "lock_contention")),
        (res_none, "no_eligible_prs", False, ("idle", 120, "none")),
        (res_dry, "dry_run_selected", False, ("idle", 120, "none")),
    ]
    for payload, expected_status, expected_promoted, expected_tuple in cases:
        assert payload["status"] == expected_status
        assert payload["promoted"] is expected_promoted
        assert payload["retry_class"] in VALID_RETRY_CLASSES
        resolved = resolve_parsed_retry_fields(
            0,
            payload,
            has_tx=False,
            valid_retry_classes=VALID_RETRY_CLASSES,
            classify_fn=classify_retry_outcome_impl,
        )
        assert resolved == expected_tuple


def test_single_pr_hotfix_trusted_logins_unions_defaults_env_and_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("AIMBA_OWNER_GATE_TRUSTED_LOGINS", "env-hotfix-bot")
    s_reg, s_hf = "1" * 40, "2" * 40
    db, k = _rec(tmp_path, 10, s_reg, 4)
    _rec(tmp_path, 20, s_hf, 4)
    pd = _pd(tmp_path, k, tmp_path / "cb_hf.json", tmp_path / "lk_hf")
    prs = [
        _pr(10, s_reg, "2026-12-01T00:00:00Z"),
        _pr(20, s_hf, "2026-12-15T12:00:00Z", ["priority:p0-hotfix"]),
    ]
    for actor in ("env-hotfix-bot", "aimba-release-train"):
        gh, _ = _gh(prs)
        ev_fn = lambda _r, _n, _p, _a=actor: [
            {"event": "labeled", "label": {"name": "priority:p0-hotfix"}, "actor": {"login": _a}}
        ]
        res = sp.run_single_pr_squash(
            CSO,
            dry_run=True,
            profiles_dir=pd,
            session_db=str(db),
            github_cli_cls=gh,
            fetch_events_fn=ev_fn,
        )
        assert res["status"] == "dry_run_selected"
        assert res["pr_number"] == 20
        assert res["trusted_p0_hotfix"] is True


def test_merge_and_relock_dual_failure_preserves_merge_error(tmp_path):
    sha = "c" * 40
    db, k = _rec(tmp_path, 91, sha, 4)
    cb = tmp_path / "cb_merge_relock.json"
    cmds = []
    ok_run = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1]
    gh, st = _gh(
        [_pr(91, sha, "2026-12-10T00:00:00Z")],
        fail_m=True,
        fail_rl=True,
        get_pr={"merged": False},
    )
    with pytest.raises(RuntimeError, match=r"Merge and post-merge relock failed.*409 merge failed.*relock 500"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_merge_relock"),
            session_db=str(db),
            github_cli_cls=gh,
            deploy_runner_fn=ok_run,
        )
    assert st["locks"] == [False, True]
    assert not cmds
    assert cb.is_file() and stat.S_IMODE(os.lstat(cb).st_mode) == 0o600
    pl = json.loads(cb.read_text("utf-8"))
    assert pl["reason"] == "merge_and_relock_failed"
    assert "409 merge failed" in pl["merge_error"]
    assert "relock 500" in pl["relock_error"]


def test_verify_receipts_uses_open_readonly_sqlite(tmp_path, monkeypatch):
    sha = "d" * 40
    db, k = _rec(tmp_path, 92, sha, 4)
    seen_paths: list[Path] = []
    real_open = gpr.open_readonly_sqlite

    def _spy_open(path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
        seen_paths.append(Path(path))
        return real_open(path, timeout=timeout)

    monkeypatch.setattr(sp, "open_readonly_sqlite", _spy_open)
    ok, reason = sp._verify_receipts(CSO, 92, sha, (2, 2), str(db), str(k), gpr.verify_gemini_pr_review_receipt)
    assert ok is True and reason == "ok"
    assert seen_paths == [gpr.receipts_db_path_for(db)]


def test_p1_mergeable_short_poll_succeeds_and_prevents_queue_jump(tmp_path):
    s_hi, s_lo = "a" * 40, "b" * 40
    db, k = _rec(tmp_path, 670, s_hi, 4)
    _rec(tmp_path, 673, s_lo, 4)
    pd = _pd(tmp_path, k, tmp_path / "cb_poll.json", tmp_path / "lk_poll")
    prs = [_list_pr(670, s_hi, "2026-12-01T00:01:00Z"), _list_pr(673, s_lo, "2026-12-01T00:02:00Z")]
    poll_seq = [
        {"head": {"sha": s_hi}, "mergeable": None, "mergeable_state": "unknown"},
        {"head": {"sha": s_hi}, "mergeable": None, "mergeable_state": "unknown"},
        {"head": {"sha": s_hi}, "mergeable": True, "mergeable_state": "clean"},
    ]
    seen_pulls, sleeps = [], []
    gh, _ = _gh(prs, get_pr=lambda n: (seen_pulls.append(n), poll_seq.pop(0) if n == 670 else {"head": {"sha": s_lo}, "mergeable": True, "mergeable_state": "clean"})[1])
    res = sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh, sleep_fn=sleeps.append)
    assert res["status"] == "dry_run_selected" and res["pr_number"] == 670
    assert seen_pulls == [670, 670, 670] and sleeps == [2.0, 2.0] and res["skipped_prs"] == []


def test_p1_mergeable_poll_budget_exhausted_returns_mergeable_unknown(tmp_path):
    shas = {n: f"{n:040x}" for n in (701, 702)}
    db, k = _rec(tmp_path, 701, shas[701], 4); _rec(tmp_path, 702, shas[702], 4)
    pd = _pd(tmp_path, k, tmp_path / "cb_budget.json", tmp_path / "lk_budget")
    prs = [_list_pr(701, shas[701], "2026-12-01T00:01:00Z"), _list_pr(702, shas[702], "2026-12-01T00:02:00Z")]
    sleeps = []
    gh, _ = _gh(prs, get_pr=lambda n: {"head": {"sha": shas[n]}, "mergeable": None, "mergeable_state": "unknown"})
    res = sp.run_single_pr_squash(
        CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh, sleep_fn=sleeps.append,
        mergeable_poll_max_retries=3, mergeable_poll_interval_seconds=2.0, mergeable_poll_budget_seconds=4.0,
    )
    assert res["status"] == "no_eligible_prs" and sleeps == [2.0, 2.0]
    assert {x["number"]: x["reason"] for x in res["skipped_prs"]} == {701: "mergeable_unknown", 702: "mergeable_unknown"}


@pytest.mark.parametrize("det_payload", [{"head": {"sha": ""}, "mergeable": True, "mergeable_state": "clean"}, {"mergeable": True, "mergeable_state": "clean"}])
def test_p1_empty_live_sha_fail_closed_stale_head_sha(tmp_path, det_payload):
    sha = "c" * 40
    db, k = _rec(tmp_path, 705, sha, 4)
    pd = _pd(tmp_path, k, tmp_path / "cb_empty_sha.json", tmp_path / "lk_empty_sha")
    gh, _ = _gh([_list_pr(705, sha, "2026-12-01T00:01:00Z")], get_pr=det_payload)
    res = sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh, sleep_fn=lambda _: None)
    assert res["status"] == "no_eligible_prs" and res["skipped_prs"] == [{"number": 705, "reason": "stale_head_sha"}]


def _install_real_gh_signal_harness(
    monkeypatch,
    guard,
    prs: list[dict],
    *,
    fallback_pr: dict | None = None,
    fallback_rc: int = 0,
    fallback_stderr: str = "",
    exhaust_budget_on_merge: bool = False,
    relock_rc: int = 0,
):
    """Wire real GitHubCLI -> _run -> run_cancellable_subprocess backed by a fake Popen."""
    import signal, time
    from scripts.ci import release_train_github as gh_mod, release_train_signal_guard as sg

    assert gh_mod.subprocess.run is gh_mod._ORIG_SUBPROCESS_RUN
    real_rcs = sg.run_cancellable_subprocess
    st: dict = {"rcs_calls": [], "popen_calls": [], "protection_locks": []}

    def _spy_rcs(argv, **kw):
        st["rcs_calls"].append((list(argv), bool(kw.get("allow_during_cleanup", False))))
        return real_rcs(argv, **kw)

    monkeypatch.setattr(gh_mod, "run_cancellable_subprocess", _spy_rcs)

    class _FakePopen:
        def __init__(self, args, **kw):
            self.args = list(args)
            self.pid = -1
            self.stdin = self.stdout = self.stderr = None
            self.returncode = None
            st["popen_calls"].append(list(self.args))

        def communicate(self, input=None, timeout=None):
            j = " ".join(self.args)
            if "rate_limit" in j:
                self.returncode = 0
                return '{"resources":{"core":{"remaining":5000,"reset":0},"graphql":{"remaining":5000,"reset":0}}}', ""
            if "pulls?state=open" in j:
                self.returncode = 0
                return json.dumps([prs]), ""
            if "/check-runs" in j:
                runs = _runs()
                self.returncode = 0
                return json.dumps([{"total_count": len(runs), "check_runs": runs}]), ""
            if "/files?" in j:
                self.returncode = 0
                return json.dumps([[{"filename": "src/a.py"}]]), ""
            if "v3.diff" in j:
                self.returncode = 0
                return "+1\n", ""
            if "-X PUT" in j and "/branches/main/protection" in j:
                locked = bool(json.loads(input or "{}").get("lock_branch"))
                st["protection_locks"].append(locked)
                if locked and relock_rc != 0:
                    self.returncode = relock_rc
                    return "", "HTTP 500: relock failed"
                self.returncode = 0
                return "{}", ""
            if "-X PUT" in j and "/merge" in j:
                guard.request_cancel(signal.SIGTERM)
                if exhaust_budget_on_merge:
                    guard._shutdown_deadline = time.monotonic() - 0.01
                raise subprocess.TimeoutExpired(self.args, timeout or 0.0)
            if "/pulls/" in j:
                if fallback_rc != 0:
                    self.returncode = fallback_rc
                    return "", fallback_stderr
                self.returncode = 0
                return json.dumps(fallback_pr if fallback_pr is not None else {"merged": False}), ""
            raise AssertionError(f"unexpected gh cmd: {self.args!r}")

        def poll(self): return self.returncode
        def terminate(self): self.returncode = -signal.SIGTERM
        def kill(self): self.returncode = -signal.SIGKILL
        def wait(self, timeout=None): return self.returncode

    monkeypatch.setattr(sg.subprocess, "Popen", _FakePopen)
    return gh_mod.GitHubCLI, st


def test_p1_shutdown_signal_guard_propagates_cancelled_and_relocks_with_cleanup(tmp_path, monkeypatch):
    from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard

    sha = "d" * 40
    db, k = _rec(tmp_path, 710, sha, 4)
    pd = _pd(tmp_path, k, tmp_path / "cb_sig.json", tmp_path / "lk_sig")

    # Case A: RunCancelledError inside gate check must propagate, not be swallowed as gate_error.
    gh_cancel, _ = _gh([_pr(710, sha, "2026-12-01T00:01:00Z")], derr={710: RunCancelledError("SIGTERM")})
    with pytest.raises(RunCancelledError, match="SIGTERM"):
        sp.run_single_pr_squash(CSO, dry_run=True, profiles_dir=pd, session_db=str(db), github_cli_cls=gh_cancel)

    # Case B: Real ShutdownSignalGuard cancellation during PUT /merge (PR not merged):
    # fallback GET and relock both pass allow_during_cleanup=True through real run_cancellable_subprocess.
    cb2 = tmp_path / "cb_sig2.json"
    cmds: list = []
    with ShutdownSignalGuard(cleanup_budget_seconds=10.0, install_handlers=False) as guard:
        gh_cls, st = _install_real_gh_signal_harness(
            monkeypatch, guard, [_pr(710, sha, "2026-12-01T00:01:00Z")], fallback_pr={"merged": False}
        )
        with pytest.raises(RunCancelledError, match="cancelled during subprocess"):
            sp.run_single_pr_squash(
                CSO,
                profiles_dir=_pd(tmp_path, k, cb2, tmp_path / "lk_sig2"),
                session_db=str(db),
                github_cli_cls=gh_cls,
                deploy_runner_fn=lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1],
            )
        assert guard.is_cancelled()
        # Prove real gate rejects non-cleanup calls while cancelled without spawning Popen.
        popen_before = len(st["popen_calls"])
        with pytest.raises(RunCancelledError, match="cancelled before launching subprocess"):
            gh_cls(CSO)._run_with_transient_retry(["gh", "api", f"repos/{CSO}/pulls/710"])
        assert len(st["popen_calls"]) == popen_before

    fb_cmd = ["gh", "api", f"repos/{CSO}/pulls/710"]
    assert [allow for argv, allow in st["rcs_calls"] if argv == fb_cmd] == [True, False]
    prot_flags = [allow for argv, allow in st["rcs_calls"] if "/branches/main/protection" in " ".join(argv)]
    assert st["protection_locks"] == [False, True] and prot_flags == [False, True]
    assert not cmds and not cb2.exists()


@pytest.mark.parametrize(
    "bad_base_pr",
    [
        {"merged": True, "merge_commit_sha": "f" * 40, "head": {"sha": "a" * 40}, "base": {"ref": "develop"}},
        {"merged": True, "merge_commit_sha": "f" * 40, "head": {"sha": "a" * 40}},
    ],
)
def test_p1_merge_fallback_rejects_mismatched_or_missing_base_ref(tmp_path, bad_base_pr):
    sha = "a" * 40
    db, k = _rec(tmp_path, 720, sha, 4)
    cb = tmp_path / "cb_base.json"
    cmds: list = []
    ok_run = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1]
    gh, st = _gh([_pr(720, sha, "2026-12-10T00:00:00Z")], fail_m=True, get_pr=bad_base_pr)
    with pytest.raises(RuntimeError, match="409 merge failed"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_base"),
            session_db=str(db),
            github_cli_cls=gh,
            deploy_runner_fn=ok_run,
        )
    assert st["locks"] == [False, True]
    assert not cmds
    assert not cb.exists()


def test_p1_merge_and_fallback_dual_failure_writes_merge_outcome_unknown_cb(tmp_path):
    sha = "b" * 40
    db, k = _rec(tmp_path, 721, sha, 4)
    cb = tmp_path / "cb_unknown.json"

    def _boom_get(_n: int) -> dict:
        raise RuntimeError("GET pull 503")

    gh, st = _gh([_pr(721, sha, "2026-12-10T00:00:00Z")], fail_m=True, get_pr=_boom_get)
    with pytest.raises(RuntimeError, match="409 merge failed"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_unknown"),
            session_db=str(db),
            github_cli_cls=gh,
        )
    assert st["locks"] == [False, True]
    assert cb.is_file()
    pl = json.loads(cb.read_text("utf-8"))
    assert pl["reason"] == "merge_outcome_unknown"
    assert "409 merge failed" in pl["merge_error"]
    assert "GET pull 503" in pl["fallback_error"]


def test_p1_relock_failure_writes_cb_before_deploy_and_updates_on_deploy_failure(tmp_path):
    sha, msha = "e" * 40, "f" * 40
    db, k = _rec(tmp_path, 722, sha, 4)
    cb = tmp_path / "cb_order.json"
    seen_before_deploy: list[dict] = []

    def _deploy_check(cmd):
        assert cb.is_file(), "relock_failed circuit breaker must be persisted before deploy starts"
        seen_before_deploy.append(json.loads(cb.read_text("utf-8")))
        return subprocess.CompletedProcess(cmd, 19, "", "deploy crash")

    gh, _ = _gh([_pr(722, sha, "2026-12-10T00:00:00Z")], msha=msha, fail_rl=True)
    with pytest.raises(RuntimeError, match=r"Post-merge deploy and relock failed.*deploy crash.*relock 500"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_order"),
            session_db=str(db),
            github_cli_cls=gh,
            deploy_runner_fn=_deploy_check,
        )
    assert len(seen_before_deploy) == 1
    assert seen_before_deploy[0]["reason"] == "relock_failed"
    final_pl = json.loads(cb.read_text("utf-8"))
    assert final_pl["reason"] == "relock_and_deploy_failed"
    assert "deploy crash" in final_pl["deploy_error"]
    assert "relock 500" in final_pl["relock_error"]


def test_p1_write_cb_failure_logs_stderr_and_does_not_mask_original_exc(tmp_path, monkeypatch, capsys):
    sha, msha = "1" * 40, "2" * 40
    db, k = _rec(tmp_path, 723, sha, 4)
    cb = tmp_path / "cb_diskfull.json"
    monkeypatch.setattr(sp, "_write_cb", lambda *_a, **_k: (_ for _ in ()).throw(OSError("No space left on device")))

    gh, _ = _gh([_pr(723, sha, "2026-12-10T00:00:00Z")], msha=msha, fail_rl=True)
    with pytest.raises(RuntimeError, match="Post-merge relock failed: relock 500"):
        sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_diskfull"),
            session_db=str(db),
            github_cli_cls=gh,
            deploy_runner_fn=lambda c: subprocess.CompletedProcess(c, 0, "", ""),
        )
    err = capsys.readouterr().err
    assert "No space left on device" in err


def test_p1_resolve_repo_trusted_logins_unified(monkeypatch):
    from scripts.ci.release_train_locking import resolve_repo_trusted_logins

    monkeypatch.setenv("AIMBA_OWNER_GATE_TRUSTED_LOGINS", "env-bot")
    res = resolve_repo_trusted_logins(CSO)
    assert {"oahcom", "oahcom0831-design", "aimba-release-train", "env-bot"} <= res
    assert resolve_repo_trusted_logins(CSO, ["Only-Me"]) == frozenset({"only-me"})
    assert "env-bot" in resolve_repo_trusted_logins("oahcom/nonexistent-repo")


def test_r9_sigterm_during_merge_recovers_merged_pr_via_cleanup_fallback(tmp_path, monkeypatch):
    from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard

    sha, msha = "a" * 40, "f" * 40
    db, k = _rec(tmp_path, 730, sha, 4)
    cb = tmp_path / "cb_r9_merged.json"
    cmds: list = []
    with ShutdownSignalGuard(cleanup_budget_seconds=10.0, install_handlers=False) as guard:
        gh_cls, st = _install_real_gh_signal_harness(
            monkeypatch,
            guard,
            [_pr(730, sha, "2026-12-01T00:01:00Z")],
            fallback_pr={"merged": True, "merge_commit_sha": msha, "head": {"sha": sha.upper()}, "base": {"ref": "main"}},
        )
        res = sp.run_single_pr_squash(
            CSO,
            profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk_r9_merged"),
            session_db=str(db),
            github_cli_cls=gh_cls,
            deploy_runner_fn=lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1],
        )
        with pytest.raises(RunCancelledError, match="cancelled before launching subprocess"):
            gh_cls(CSO)._run_with_transient_retry(["gh", "api", f"repos/{CSO}/pulls/730"])

    assert res["status"] == "merged" and res["merge_sha"] == msha and res["deployed"] is True
    assert cmds == [["sudo", "-n", "/usr/local/sbin/svc-deploy", "so-mcp"]]
    assert not cb.exists()
    fb_cmd = ["gh", "api", f"repos/{CSO}/pulls/730"]
    assert [allow for argv, allow in st["rcs_calls"] if argv == fb_cmd] == [True, False]
    assert [allow for argv, allow in st["rcs_calls"] if "/branches/main/protection" in " ".join(argv)] == [False, True]


def test_r9_sigterm_during_merge_fallback_failure_writes_cb_fail_closed(tmp_path, monkeypatch):
    from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard

    sha = "b" * 40
    db, k = _rec(tmp_path, 731, sha, 4)

    # (c1) Fallback GET fails with non-transient API error while cancelled; relock succeeds -> merge_outcome_unknown.
    cb1 = tmp_path / "cb_r9_api.json"
    with ShutdownSignalGuard(cleanup_budget_seconds=10.0, install_handlers=False) as guard:
        gh_cls, st1 = _install_real_gh_signal_harness(
            monkeypatch,
            guard,
            [_pr(731, sha, "2026-12-01T00:01:00Z")],
            fallback_rc=1,
            fallback_stderr="HTTP 500: Internal Server Error",
        )
        with pytest.raises(RunCancelledError, match="cancelled during subprocess"):
            sp.run_single_pr_squash(
                CSO, profiles_dir=_pd(tmp_path, k, cb1, tmp_path / "lk_r9_api"), session_db=str(db), github_cli_cls=gh_cls
            )
        with pytest.raises(RunCancelledError, match="cancelled before launching subprocess"):
            gh_cls(CSO)._run_with_transient_retry(["gh", "api", f"repos/{CSO}/pulls/731"])
    assert st1["protection_locks"] == [False, True]
    assert cb1.is_file()
    pl1 = json.loads(cb1.read_text("utf-8"))
    assert pl1["reason"] == "merge_outcome_unknown"
    assert "RunCancelledError" in pl1["merge_error"]
    assert "HTTP 500" in pl1["fallback_error"]
    assert set(pl1) == {"reason", "repo", "pr_number", "head_sha", "merge_sha", "service", "merge_error", "fallback_error", "error", "timestamp"}

    # (c2) Cleanup budget exhausted -> fallback GET rejected by real run_cancellable_subprocess,
    # writes merge_outcome_unknown first, then relock also fails -> merge_and_relock_failed with fallback_error preserved.
    cb2 = tmp_path / "cb_r9_budget.json"
    writes: list[dict] = []
    real_write_cb = sp._write_cb
    monkeypatch.setattr(sp, "_write_cb", lambda p, payload: (writes.append(dict(payload)), real_write_cb(p, payload))[1])
    with ShutdownSignalGuard(cleanup_budget_seconds=10.0, install_handlers=False) as guard:
        gh_cls2, st2 = _install_real_gh_signal_harness(
            monkeypatch, guard, [_pr(731, sha, "2026-12-01T00:01:00Z")], exhaust_budget_on_merge=True
        )
        with pytest.raises(RuntimeError, match=r"Merge and post-merge relock failed.*cleanup budget exhausted"):
            sp.run_single_pr_squash(
                CSO, profiles_dir=_pd(tmp_path, k, cb2, tmp_path / "lk_r9_budget"), session_db=str(db), github_cli_cls=gh_cls2
            )
    fb_cmd = ["gh", "api", f"repos/{CSO}/pulls/731"]
    assert [allow for argv, allow in st2["rcs_calls"] if argv == fb_cmd] == [True]
    assert fb_cmd not in st2["popen_calls"]
    assert len(writes) == 2
    assert writes[0]["reason"] == "merge_outcome_unknown" and "cleanup budget exhausted" in writes[0]["fallback_error"]
    assert writes[1]["reason"] == "merge_and_relock_failed"
    assert "cleanup budget exhausted" in writes[1]["fallback_error"]
    assert "cleanup budget exhausted" in writes[1]["relock_error"]
    assert cb2.is_file() and json.loads(cb2.read_text("utf-8")) == writes[1]


@pytest.mark.parametrize("stub_kind", ["minimal", "posonly"])
@pytest.mark.parametrize("merged", [False, True])
def test_r9_fallback_get_compatible_with_minimal_retry_stubs(tmp_path, stub_kind, merged):
    sha, msha = "c" * 40, "e" * 40
    db, k = _rec(tmp_path, 732, sha, 4)
    base_gh, st = _gh(
        [_pr(732, sha, "2026-12-10T00:00:00Z")],
        fail_m=True,
        get_pr={"merged": True, "merge_commit_sha": msha, "head": {"sha": sha}, "base": {"ref": "main"}} if merged else {"merged": False},
    )
    if stub_kind == "minimal":
        class _StubGH(base_gh):
            def _run_with_transient_retry(self, args):
                return super()._run_with_transient_retry(args)
    else:
        class _StubGH(base_gh):
            def _run_with_transient_retry(self, args, allow_during_cleanup=False, /):
                return super()._run_with_transient_retry(args, allow_during_cleanup=allow_during_cleanup)

    cb = tmp_path / f"cb_stub_{stub_kind}_{merged}.json"
    cmds: list = []
    ok_run = lambda c: (cmds.append(c), subprocess.CompletedProcess(c, 0, "", ""))[1]
    if merged:
        res = sp.run_single_pr_squash(CSO, profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk"), session_db=str(db), github_cli_cls=_StubGH, deploy_runner_fn=ok_run)
        assert res["status"] == "merged" and res["merge_sha"] == msha and len(cmds) == 1
    else:
        with pytest.raises(RuntimeError, match="409 merge failed"):
            sp.run_single_pr_squash(CSO, profiles_dir=_pd(tmp_path, k, cb, tmp_path / "lk"), session_db=str(db), github_cli_cls=_StubGH, deploy_runner_fn=ok_run)
        assert not cmds
    assert st["locks"] == [False, True] and not cb.exists()


@pytest.mark.parametrize("exc_kind", ["cancel", "rate_limit"])
def test_r9_verify_trusted_p0_hotfix_actor_propagates_cancel_and_rate_limit(tmp_path, exc_kind):
    from scripts.ci.gh_transient_retry import RateLimitExceededError
    from scripts.ci.owner_gate_state import verify_trusted_p0_hotfix_actor
    from scripts.ci.release_train_signal_guard import RunCancelledError

    exc_cls = RunCancelledError if exc_kind == "cancel" else RateLimitExceededError
    boom = lambda *_a: (_ for _ in ()).throw(exc_cls("stop"))
    with pytest.raises(exc_cls, match="stop"):
        verify_trusted_p0_hotfix_actor(CSO, 733, trusted_logins=frozenset({"oahcom"}), fetch_events_fn=boom)
    assert verify_trusted_p0_hotfix_actor(CSO, 733, trusted_logins=frozenset({"oahcom"}), fetch_events_fn=lambda *_a: (_ for _ in ()).throw(RuntimeError("api 500"))) == (False, "p0_hotfix_denied_api_error")

    sha = "d" * 40
    db, k = _rec(tmp_path, 733, sha, 4)
    gh, _ = _gh([_pr(733, sha, "2026-12-10T00:00:00Z", ["priority:p0-hotfix"])])
    with pytest.raises(exc_cls, match="stop"):
        sp.run_single_pr_squash(
            CSO, dry_run=True, profiles_dir=_pd(tmp_path, k, tmp_path / "cb_hf_prop.json", tmp_path / "lk_hf_prop"),
            session_db=str(db), github_cli_cls=gh, fetch_events_fn=boom,
        )


def test_r9_deploy_cb_payload_omits_reason_key(tmp_path):
    sha, msha, cb = "a" * 40, "b" * 40, tmp_path / "cb_dep_keys.json"
    cand = sp._Cand(734, sha, "", "main", False, frozenset(), True, "clean")
    with pytest.raises(RuntimeError, match="Post-merge deploy failed"):
        sp._run_deploy(CSO, cand, msha, "so-mcp", cb, lambda c: subprocess.CompletedProcess(c, 5, "", "boom"))
    pl = json.loads(cb.read_text("utf-8"))
    assert "reason" not in pl
    assert set(pl) == {"repo", "pr_number", "head_sha", "merge_sha", "service", "returncode", "error", "timestamp"}
