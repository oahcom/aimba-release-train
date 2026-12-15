"""Tests for ART-PR5 single_pr_squash release mode."""
from __future__ import annotations

import fcntl, json, os, sqlite3, stat, subprocess, sys
from pathlib import Path
import pytest

R = Path(__file__).resolve().parents[2]
if str(R) not in sys.path: sys.path.insert(0, str(R))
from scripts.ci import release_train as rt, release_train_gemini_pr_receipts as gpr, release_train_single_pr as sp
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


def _gh(prs, *, files=None, diffs=None, checks=None, msha="m" * 40, fail_m=False):
    files, diffs, checks, st = files or {}, diffs or {}, checks or {}, {"locks": [], "merges": [], "calls": [], "checks": [], "diffs": []}
    class GH:
        def __init__(self, r, dry_run=False): self.repo, self.dry_run = r, dry_run
        def reconcile_main_protection(self, c, **kw): st["locks"].append(kw.get("locked"))
        def get_check_runs(self, sha): st["checks"].append(sha); return checks.get(sha, _runs())
        def _run_with_transient_retry(self, args, *, input_text=None, **kw):
            st["calls"].append(list(args)); j = " ".join(args)
            if "pulls?state=open" in j: return json.dumps([prs])
            if "-X PUT" in j and "/merge" in j:
                st["merges"].append((args[-3], json.loads(input_text or "{}")))
                if fail_m: raise RuntimeError("409 merge failed")
                return json.dumps({"merged": True, "sha": msha})
            if "/files?" in j: return json.dumps([files.get(int(j.split("/pulls/")[1].split("/")[0]), [{"filename": "src/a.py"}])])
            if "v3.diff" in j: n = int(j.split("/pulls/")[1].split()[0]); st["diffs"].append(n); return diffs.get(n, "+1\n")
            raise AssertionError(j)
    return GH, st


def test_safety_circuit_breaker_and_lock(tmp_path):
    for bad in ("oahcom/vm43-ops", "OAHCOM/VM43-OPS"):
        with pytest.raises(RuntimeError, match="forbidden repo"): sp.run_single_pr_squash(bad)
    with pytest.raises(RuntimeError, match="enabled is false"): sp.run_single_pr_squash("oahcom/aimba-release-train")
    with pytest.raises(RuntimeError, match="mode is 'daily_batch_ff'"): sp.run_single_pr_squash("oahcom/AiMemoryBrainArchitecture")
    cb = tmp_path / "cb.json"; cb.write_text('{"open": true}', "utf-8"); dep, (gh, st) = [], _gh([])
    assert sp.run_single_pr_squash(CSO, circuit_breaker_path=str(cb), github_cli_cls=gh, deploy_runner_fn=lambda c: dep.append(c)) == {"mode": "single_pr_squash", "repo": CSO, "status": "circuit_open", "circuit_breaker_path": str(cb)} and not st["calls"] and not st["locks"] and not dep
    cbl = tmp_path / "cb-link.json"; os.symlink(tmp_path / "missing.json", cbl)
    assert sp.run_single_pr_squash(CSO, circuit_breaker_path=str(cbl), github_cli_cls=gh)["status"] == "circuit_open" and not st["calls"]
    lk = tmp_path / "lk"
    with open(lk, "w", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert sp.run_single_pr_squash(CSO, lock_file=str(lk), circuit_breaker_path=str(tmp_path / "none"), github_cli_cls=gh) == {"mode": "single_pr_squash", "repo": CSO, "status": "skipped_train_active"}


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
