"""ART-PR3 tests."""
from __future__ import annotations

import io, json, sys
from datetime import datetime
from pathlib import Path
import pytest

R = Path(__file__).resolve().parents[2]
if str(R) not in sys.path: sys.path.insert(0, str(R))
from scripts.ci import _release_train_turbo_helpers as th, release_train as rt, release_train_github as ghm, release_train_locking as rl
from scripts.ci.release_train_selection import CST
from scripts.ci.repo_profile import DEFAULT_REPO_PROFILES_DIR as PDIR, RepoProfileError, get_repo_profile
from scripts.ci._test_daily_batch_profile_helpers import write_daily_batch_ff_profiles_dir

CSO, ART, AMBA = "oahcom/chatgpt-session-ops", "oahcom/aimba-release-train", "oahcom/AiMemoryBrainArchitecture"
_B, _T, _P = (lambda _: ("release/2026-12-15", "release/2026-12-16")), (lambda _: "v2026.12.15"), "[aimba-health-v1] "


class _GH:
    def __init__(self, r, *, dry_run=False): self.m, self.r = [], []; _GH.last = self
    def reconcile_main_protection(self, c, **kw): self.m.append({"c": list(c), **kw})
    def __getattr__(self, n): return lambda *a, **kw: (self.r.append(n), [] if n == "list_release_branches" else False)[1]


class _Leg:
    def __init__(self, r, *, dry_run=False): self.m, self.t = [], []; _Leg.last = self
    def reconcile_main_protection(self, c, *, locked=True): self.m.append((list(c), locked))
    def tag_exists(self, t): self.t.append(t); return False
    branch_exists, list_release_branches = staticmethod(lambda b: True), staticmethod(lambda: [])
    reconcile_integration_release_protection = staticmethod(lambda b, c, *, locked=False: None)


def test_ensure_locks_multi_repo_and_fail_closed(tmp_path):
    fn = rl._ensure_branch_locks_impl
    kw = dict(github_cli_cls=_GH, load_required_checks_fn=lambda: (_ for _ in ()).throw(AssertionError()), daily_release_branches_fn=_B, daily_release_tag_fn=_T)
    r1 = fn(CSO, lock_file=str(tmp_path / "c"), **kw); c = _GH.last.m[0]
    assert r1["status"] == "reconciled" and r1["locked_branches"] == ["main"] and len(r1["reconciled_main_checks"]) == 9 and not _GH.last.r
    assert [c[k] for k in ("locked", "strict", "enforce_admins", "allow_force_pushes", "allow_deletions", "required_linear_history", "required_conversation_resolution")] == [True, False, True, False, False, False, False] and len(c["check_specs"]) == 9 and all(i == 15368 for _, i in c["check_specs"])
    r2 = fn(ART, lock_file=str(tmp_path / "a"), **kw); a = _GH.last.m[0]
    assert r2["locked_branches"] == ["main"] and r2["reconciled_main_checks"] == ["pytest"] and not _GH.last.r and a["strict"] and a["required_linear_history"] and a["check_specs"] == [("pytest", 15368)]
    r3 = fn(AMBA, lock_file=str(tmp_path / "am"), **kw); am = _GH.last.m[0]
    assert r3["status"] == "reconciled" and r3["locked_branches"] == ["main"] and len(r3["reconciled_main_checks"]) == 3 and not _GH.last.r and am["strict"] and am["check_specs"] == [("BMCP conformance suite (hard gate)", 15368), ("GOV-DOC-001 structural checks", 15368), ("Test reachability", 15368)]
    daily_dir = write_daily_batch_ff_profiles_dir(tmp_path / "daily_leg", "oahcom/daily-batch-legacy")
    res = fn("oahcom/daily-batch-legacy", now=datetime(2026, 12, 15, 12, tzinfo=CST), lock_file=str(tmp_path / "m"), sync_active_branches=False, profiles_dir=daily_dir, github_cli_cls=_Leg, load_required_checks_fn=lambda: ["a"], daily_release_branches_fn=_B, daily_release_tag_fn=_T, should_keep_locked_fn=lambda *a, **kw: False)
    assert res["status"] == "reconciled" and _Leg.last.m == [(["a"], True)] and _Leg.last.t == ["v2026.12.15"]
    for r in ("oahcom/vm43-ops", "OAHCOM/VM43-OPS"):
        with pytest.raises(RuntimeError, match="vm43-ops"): fn(r, **kw)
    raw = json.loads((PDIR / "oahcom__aimba-release-train.json").read_text()); raw["branch_protection"]["watchdog_enabled"] = False
    d = tmp_path / "o"; d.mkdir(); (d / "a.json").write_text(json.dumps(raw))
    with pytest.raises(RuntimeError, match="watchdog_enabled is false"): fn(ART, profiles_dir=d, **kw)
    d2 = tmp_path / "b"; d2.mkdir(); (d2 / "b.json").write_text("{")
    with pytest.raises(RepoProfileError): fn(ART, profiles_dir=d2, **kw)


def test_github_payload_cli_lock_and_health_v1(monkeypatch, capsys):
    sent = []; gh = ghm.GitHubCLI(CSO, dry_run=False)
    gh._run_with_transient_retry = lambda cmd, *, input_text=None, **kw: sent.append(json.loads(input_text))
    gh.reconcile_main_protection(["u"], locked=True)
    assert set(sent[-1]) == {"required_status_checks", "enforce_admins", "required_pull_request_reviews", "restrictions", "allow_force_pushes", "allow_deletions", "lock_branch"}
    gh.reconcile_main_protection(["pytest"], locked=True, strict=False, required_linear_history=True, required_conversation_resolution=False, check_specs=[("pytest", 15368)])
    assert sent[-1]["required_status_checks"] == {"strict": False, "checks": [{"context": "pytest", "app_id": 15368}]} and sent[-1]["required_linear_history"] is True and sent[-1]["required_conversation_resolution"] is False
    seen, el = [], ["--ensure-locks", "--repo"]
    monkeypatch.setattr(rt, "ensure_branch_locks", lambda r, *, lock_file=None, **kw: (seen.append((r, lock_file)), {"status": "reconciled"})[1])
    for av in ([*el, CSO], [*el, CSO, "--lock-file", "/tmp/c"], [*el, "o/u"]): assert rt.main(av) == 0
    capsys.readouterr()
    assert seen == [(CSO, get_repo_profile(CSO).state_isolation.lock_file), (CSO, "/tmp/c"), ("o/u", rt.DEFAULT_LOCK_FILE)]
    s, e = "0" * 40, "f" * 40; p = f"/var/lib/art/{s}/scripts/ci/_h.py"
    assert th.resolve_scripts_sha(script_path=p, env={}) == s and th.resolve_scripts_sha(script_path=p, env={"AIMBA_SCRIPTS_SHA": e}) == e
    buf = io.StringIO(); d = th.emit_aimba_health_v1("ready", scripts_sha=s, invocation_id="i1", stream=buf)
    assert json.loads(buf.getvalue().strip().removeprefix(_P)) == d == {"invocation_id": "i1", "schema_version": 1, "scripts_sha": s, "state": "ready"}
    with pytest.raises(ValueError, match="invalid aimba-health-v1 state"): th.emit_aimba_health_v1("x", stream=buf)
    monkeypatch.setenv("INVOCATION_ID", "i2"); monkeypatch.setenv("AIMBA_SCRIPTS_SHA", e)
    for n, ek in (("supervisor_start", dict(repo=CSO, scripts_sha=e, invocation_id="i2")), ("cycle_end", dict(action="idle_sleep", retry_class="idle")), ("cycle_end", dict(action="fatal_exit", retry_class="fatal"))): th.log_turbo_event(n, **ek)
    lns = [x for x in capsys.readouterr().out.splitlines() if x.strip()]
    ev = [json.loads(x.removeprefix(_P)) for x in lns if x.startswith(_P)]
    assert sum(x.startswith("[turbo] ") for x in lns) == 3 and [x["state"] for x in ev] == ["ready", "cycle_ok", "fatal"] and all(x == {"schema_version": 1, "scripts_sha": e, "invocation_id": "i2", "state": x["state"]} for x in ev)
