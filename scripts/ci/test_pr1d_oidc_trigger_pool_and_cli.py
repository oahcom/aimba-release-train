"""PR 1D tests: multi-repo OIDC trigger, SQLite jti replay, eval pool hardening/wiring, CLI, pr_gate, and P3 fixes."""
from __future__ import annotations

import http.client
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CI_DIR = _REPO_ROOT / "scripts" / "ci"
for _p in (str(_REPO_ROOT), str(_CI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _eval_concurrency_pool as pool
import _governance_path_guard as gpg
import owner_gate_http_trigger as trig
import release_train_locking as rl
import release_train_pr_gate as pr_gate
import release_train_selection as sel
import release_train_single_pr as sp
from owner_gate_state import OwnerReviewOutcome
from release_train_signal_guard import ShutdownSignalGuard
from repo_profile import load_repo_profile

REPO_A = "oahcom/repo-alpha"
REPO_B = "oahcom/repo-beta"
REPO_RO = "oahcom/vm43-ops"
WF_PREFIX = "oahcom/aimba-release-train/.github/workflows/reusable-owner-gate-oidc.yml@"
PINNED_WF_SHA = "1" * 40
GH_SHA = "2" * 40
HEAD_SHA = "3" * 40


def _make_rsa() -> tuple[Any, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": "pr1d-kid-1", "use": "sig", "alg": "RS256"})
    return priv, jwk


def _mint_v2_oidc(
    priv: Any,
    *,
    repo: str = REPO_A,
    pr_num: int = 42,
    sha: str = GH_SHA,
    jti: str = "jti-001",
    job_workflow_ref: str | None = None,
    workflow_ref: str | None = None,
    ref: str | None = None,
    aud: str = "https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger",
    exp_offset: int = 300,
) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": trig.ISSUER,
        "aud": aud,
        "iat": now,
        "nbf": now - 5,
        "exp": now + exp_offset,
        "jti": jti,
        "sha": sha,
        "repository": repo,
        "repository_owner": repo.split("/", 1)[0],
        "job_workflow_ref": job_workflow_ref or f"{WF_PREFIX}{PINNED_WF_SHA}",
        "workflow_ref": workflow_ref or f"{repo}/.github/workflows/owner-gate.yml@refs/pull/{pr_num}/merge",
    }
    if ref is not None:
        payload["ref"] = ref
    else:
        payload["ref"] = f"refs/pull/{pr_num}/merge"
    return jwt.encode(payload, priv, algorithm="RS256", headers={"kid": "pr1d-kid-1", "typ": "JWT"})


def _write_v2_profile(
    pdir: Path,
    state_root: Path,
    *,
    repo: str,
    enabled: bool = True,
    pre_review_only: bool = False,
    oidc_enabled: bool = True,
    watchdog_enabled: bool = True,
    mode: str = "single_pr_squash",
    target_branch_pattern: str = r"^main$",
) -> Path:
    slug = repo.replace("/", "__")
    sr = state_root / slug
    sr.mkdir(parents=True, exist_ok=True)
    (sr / "sync").mkdir(exist_ok=True)
    (sr / "mirror").mkdir(exist_ok=True)
    (sr / "cleanup").mkdir(exist_ok=True)
    doc = {
        "schema_version": 2,
        "repo": repo,
        "enabled": enabled,
        "default_branch": "main",
        "pre_review_only": pre_review_only,
        "github_auth_mode": "readonly_comment_only" if pre_review_only else "default",
        "oidc_trigger": {
            "enabled": oidc_enabled,
            "caller_workflow_path": ".github/workflows/owner-gate.yml",
            "reusable_workflow_ref_prefix": WF_PREFIX,
        },
        "governance_flags": {"require_eleven_questions": False, "auto_squash_merge": False},
        "merge_strategy": {
            "mode": mode,
            "target_branch_pattern": target_branch_pattern,
            "max_diff_bytes": 65536,
            "max_commits_per_batch": 1,
            "require_linked_issue": False,
        },
        "review_gate": {
            "provider": "owner_gate_and_review_evidence",
            "owners_config_path": "scripts/ci/config/release-owners.json",
            "eval_provider": None,
            "require_review_evidence": True,
            "clean_review_rounds": 0,
            "reviews_per_round": 0,
            "gemini_hmac_key_path": None,
            "baseline_mode": "repo_baseline",
            "trusted_logins": ["oahcom"],
        },
        "required_ci": {
            "source": "inline_checks",
            "file_path": None,
            "checks": [{"context": "ci", "app_id": 15368}],
        },
        "branch_protection": {
            "lock_main": False if pre_review_only else True,
            "watchdog_enabled": watchdog_enabled,
            "strict_status_checks": False,
            "enforce_admins": True,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "required_linear_history": False,
            "required_conversation_resolution": False,
            "reconcile_daily_release_branches": False,
        },
        "post_merge_deploy": {
            "deploy_service": None,
            "circuit_breaker_path": None,
            "deploy_unit_globs": [],
            "lockfile_globs": [],
        },
        "state_isolation": {
            "lock_file": str(sr / "train.lock"),
            "status_file": str(sr / "status.json"),
            "attempt_state_file": str(sr / "attempts.json"),
            "integrated_conflict_state_file": str(sr / "conflicts.json"),
            "git_mirror_path": str(sr / "mirror"),
            "sync_repo_dir": str(sr / "sync"),
            "pending_cleanup_dir": str(sr / "cleanup"),
        },
        "hotfix_priority": {"enabled": False, "label": "priority:p0-hotfix", "trusted_only": True},
    }
    path = pdir / f"{slug}.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


class _JWKSServer:
    def __init__(self, jwk: dict[str, Any]) -> None:
        raw = json.dumps({"keys": [jwk]}).encode("utf-8")

        class _H(BaseHTTPRequestHandler):
            def log_message(self, *_a: Any) -> None:
                return

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._srv = HTTPServer(("127.0.0.1", 0), _H)
        self.url = f"http://127.0.0.1:{self._srv.server_address[1]}/jwks"
        self._t = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def __enter__(self) -> "_JWKSServer":
        self._t.start()
        return self

    def __exit__(self, *_a: Any) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._t.join(timeout=3)


class TestEvalPoolHardening(unittest.TestCase):
    def test_base_exception_after_claim_releases_lease_and_secures_sidecars(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eval_slots.sqlite3"
            cfg = pool.EvalPoolConfig(db_path=db, max_concurrency=1, wait_timeout_seconds=10, lease_seconds=60, poll_seconds=0.05)
            old_umask = os.umask(0o022) if os.name == "posix" else None
            try:
                orig_claim = pool._attempt_claim_slot
                fired = {"done": False}

                def _claim_then_interrupt(*args: Any, **kwargs: Any) -> Any:
                    lease = orig_claim(*args, **kwargs)
                    if not fired["done"]:
                        fired["done"] = True
                        raise KeyboardInterrupt("simulated post-claim interrupt")
                    return lease

                with mock.patch.object(pool, "_attempt_claim_slot", side_effect=_claim_then_interrupt):
                    with self.assertRaises(KeyboardInterrupt):
                        with pool.acquire_eval_slot(REPO_A, config=cfg):
                            self.fail("should not enter body")
                # Lease MUST have been released cleanly so pool is empty and immediately reacquirable
                self.assertEqual(pool.list_active_eval_slots(db), [])
                with pool.acquire_eval_slot(REPO_A, config=cfg) as lease:
                    self.assertEqual(lease.slot_id, 1)
                self.assertEqual(pool.list_active_eval_slots(db), [])
                if os.name == "posix":
                    for suffix in ("", "-wal", "-shm"):
                        target = Path(f"{db}{suffix}")
                        if target.exists():
                            self.assertEqual(stat.S_IMODE(target.lstat().st_mode), 0o600, str(target))
            finally:
                if old_umask is not None:
                    os.umask(old_umask)

    def test_real_multiprocess_concurrency_cap_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eval_slots.sqlite3"
            out_log = Path(td) / "events.log"
            worker_code = (
                "import sys, time\n"
                f"sys.path.insert(0, {str(_CI_DIR)!r})\n"
                "from pathlib import Path\n"
                "import _eval_concurrency_pool as p\n"
                "cfg = p.EvalPoolConfig(Path(sys.argv[1]), 1, 15, 60, 0.05)\n"
                "with p.acquire_eval_slot(sys.argv[2], config=cfg):\n"
                "    with open(sys.argv[3], 'a', encoding='utf-8') as f: f.write('ENTER:' + sys.argv[2] + '\\n')\n"
                "    time.sleep(0.25)\n"
                "    with open(sys.argv[3], 'a', encoding='utf-8') as f: f.write('EXIT:' + sys.argv[2] + '\\n')\n"
            )
            p1 = subprocess.Popen([sys.executable, "-c", worker_code, str(db), REPO_A, str(out_log)])
            p2 = subprocess.Popen([sys.executable, "-c", worker_code, str(db), REPO_B, str(out_log)])
            self.assertEqual(p1.wait(timeout=15), 0)
            self.assertEqual(p2.wait(timeout=15), 0)
            lines = out_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 4)
            # With max_concurrency=1, ENTER/EXIT must strictly alternate (never two ENTERs in a row)
            self.assertTrue(lines[0].startswith("ENTER:"))
            self.assertTrue(lines[1].startswith("EXIT:"))
            self.assertTrue(lines[2].startswith("ENTER:"))
            self.assertTrue(lines[3].startswith("EXIT:"))
            self.assertEqual(pool.list_active_eval_slots(db), [])


class TestMultiRepoOidcTriggerAndJti(unittest.TestCase):
    def test_from_env_strict_bounds(self) -> None:
        with self.assertRaises(ValueError):
            trig.OwnerGateHttpTriggerConfig.from_env({"AIMBA_OWNER_GATE_HTTP_MAX_WORKERS": "17"})
        with self.assertRaises(ValueError):
            trig.OwnerGateHttpTriggerConfig.from_env({"AIMBA_OWNER_GATE_HTTP_MAX_QUEUE": "3"})
        with self.assertRaises(ValueError):
            trig.OwnerGateHttpTriggerConfig.from_env({"AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS": "121"})

    def test_multi_repo_oidc_pinned_sha_jti_replay_and_github_sha_binding(self) -> None:
        priv, jwk = _make_rsa()
        with tempfile.TemporaryDirectory() as td, _JWKSServer(jwk) as jwks_srv:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            prof_a_path = _write_v2_profile(pdir, root / "state", repo=REPO_A, oidc_enabled=True)
            _write_v2_profile(pdir, root / "state", repo=REPO_B, oidc_enabled=False)
            prof_a = load_repo_profile(prof_a_path)
            jti_db = root / "oidc_jti_replay.sqlite3"
            slots_db = root / "eval_slots.sqlite3"
            dispatched: list[tuple[str, int, str]] = []
            done = threading.Event()

            def _disp(r: str, n: int, s: str) -> dict[str, Any]:
                dispatched.append((r, n, s))
                done.set()
                return {"status": "evaluated"}

            cfg = trig.OwnerGateHttpTriggerConfig(
                host="127.0.0.1", port=0, jwks_url=jwks_srv.url,
                multi_repo_mode=True, profiles_dir=pdir,
                jti_replay_db_path=jti_db, eval_slots_db_path=slots_db,
            )
            srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=_disp)
            srv.start()
            try:
                host, port = srv.server_address

                def _post(tok: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
                    raw = json.dumps(body).encode("utf-8")
                    conn = http.client.HTTPConnection(host, port, timeout=5)
                    conn.request("POST", "/v1/owner-gate/trigger", body=raw, headers={
                        "Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Content-Length": str(len(raw)),
                    })
                    resp = conn.getresponse()
                    out = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    return resp.status, out

                base_body = {"repo": REPO_A, "pr_number": 42, "head_sha": HEAD_SHA, "github_sha": GH_SHA}

                # Mutable job_workflow_ref rejected
                tok_mut = _mint_v2_oidc(priv, jti="j-mut", job_workflow_ref=f"{WF_PREFIX}refs/heads/main")
                c, b = _post(tok_mut, base_body)
                self.assertEqual((c, b["error"]), (403, "OIDC_CLAIM_MISMATCH"))

                # Mismatched github_sha rejected (distinct from head_sha)
                tok_sha = _mint_v2_oidc(priv, jti="j-sha", sha="9" * 40)
                c, b = _post(tok_sha, base_body)
                self.assertEqual((c, b["error"]), (403, "OIDC_CLAIM_MISMATCH"))

                # Disabled oidc_trigger repo rejected
                tok_dis = _mint_v2_oidc(priv, repo=REPO_B, jti="j-dis")
                c, b = _post(tok_dis, {"repo": REPO_B, "pr_number": 42, "head_sha": HEAD_SHA, "github_sha": GH_SHA})
                self.assertEqual((c, b["error"]), (403, "OIDC_REPO_NOT_ENABLED"))

                # Mismatched ref claim rejected
                tok_ref = _mint_v2_oidc(priv, jti="j-ref", ref="refs/pull/99/merge")
                c, b = _post(tok_ref, base_body)
                self.assertEqual((c, b["error"]), (403, "OIDC_CLAIM_MISMATCH"))

                # Valid request accepted once, then exact replay rejected with 401 OIDC_TOKEN_REPLAYED
                tok_ok = _mint_v2_oidc(priv, jti="j-ok-1", ref="refs/pull/42/merge")
                c1, b1 = _post(tok_ok, base_body)
                self.assertEqual((c1, b1["status"]), (202, "accepted"))
                self.assertTrue(done.wait(timeout=3.0))
                self.assertEqual(dispatched, [(REPO_A, 42, HEAD_SHA)])
                c2, b2 = _post(tok_ok, base_body)
                self.assertEqual((c2, b2["error"]), (401, "OIDC_TOKEN_REPLAYED"))

                # P2-1: invalid JWT targeting unknown repo must return 401 BEFORE profile lookup (no repo enum)
                c_bad, b_bad = _post("not.a.jwt", {"repo": "oahcom/nonexistent", "pr_number": 1, "head_sha": HEAD_SHA, "github_sha": GH_SHA})
                self.assertEqual((c_bad, b_bad["error"]), (401, "OIDC_TOKEN_INVALID"))

                # P2-1: token missing required 'ref' claim must be rejected Fail-Closed
                now_ts = int(time.time())
                no_ref_tok = jwt.encode(
                    {
                        "iss": trig.ISSUER, "aud": cfg.audience, "iat": now_ts, "nbf": now_ts - 5, "exp": now_ts + 300,
                        "jti": "j-no-ref", "sha": GH_SHA, "repository": REPO_A, "repository_owner": "oahcom",
                        "job_workflow_ref": f"{WF_PREFIX}{PINNED_WF_SHA}",
                        "workflow_ref": f"{REPO_A}/.github/workflows/owner-gate.yml@refs/pull/42/merge",
                    },
                    priv, algorithm="RS256", headers={"kid": "pr1d-kid-1", "typ": "JWT"},
                )
                c_nr, b_nr = _post(no_ref_tok, base_body)
                self.assertEqual((c_nr, b_nr["error"]), (401, "OIDC_TOKEN_INVALID"))

                self.assertIsNotNone(prof_a.v2_ext)
            finally:
                srv.stop()

    def test_jti_replay_leeway_window_restart_persistence_and_multiprocess_race(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jti_db = Path(td) / "oidc_jti_replay.sqlite3"
            store1 = trig.OIDCJtiReplayStore(jti_db)
            # P0-1: exp=1000 must stay blocked throughout [999, 1030+] leeway window and only purge past exp+60
            self.assertTrue(store1.claim("jti-lw", REPO_A, 1000, now_epoch=999))
            for ts in (1001, 1002, 1030, 1059):
                self.assertFalse(store1.claim("jti-lw", REPO_A, 1000, now_epoch=ts), f"replayed at now={ts}")
            # Restart persistence via fresh store instance
            store2 = trig.OIDCJtiReplayStore(jti_db)
            self.assertFalse(store2.claim("jti-lw", REPO_A, 1000, now_epoch=1030))
            # After leeway + margin, expired row is safely purged and reclaimable
            self.assertTrue(store2.claim("jti-lw", REPO_A, 2000, now_epoch=1061))

            # Real 4-process concurrent jti claim race: strictly 1 True, 3 False
            exp_now = int(time.time()) + 300
            racer_code = (
                f"import sys; sys.path[:0] = [{str(_REPO_ROOT)!r}, {str(_CI_DIR)!r}]; "
                "from scripts.ci.owner_gate_http_trigger import OIDCJtiReplayStore; "
                "print('WIN' if OIDCJtiReplayStore(sys.argv[1]).claim('race-jti', 'oahcom/repo-alpha', int(sys.argv[2])) else 'DUP')"
            )
            procs = [subprocess.Popen([sys.executable, "-c", racer_code, str(jti_db), str(exp_now)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(4)]
            res_pairs = [(p.communicate(timeout=15), p.returncode) for p in procs]
            outs = [pair[0][0].strip() for pair in res_pairs]
            self.assertTrue(all(rc == 0 for _o, rc in res_pairs), res_pairs)
            self.assertEqual(outs.count("WIN"), 1, outs)
            self.assertEqual(outs.count("DUP"), 3, outs)

    def test_pre_review_only_startup_probe_and_isolated_owner_review_env(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            prof_path = _write_v2_profile(pdir, root / "state", repo=REPO_RO, enabled=False, pre_review_only=True, oidc_enabled=True, watchdog_enabled=False)
            cfg = trig.OwnerGateHttpTriggerConfig(
                host="127.0.0.1", port=0, multi_repo_mode=True, profiles_dir=pdir,
                jti_replay_db_path=root / "jti.sqlite3", eval_slots_db_path=root / "slots.sqlite3",
            )
            # P0-2: start() MUST fail closed before listening when pre_review_only token missing
            srv_bad = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=lambda *a: {"status": "ok"}, env={"GH_TOKEN": "admin-tok"}, permission_verifier=lambda r, t: None)
            with self.assertRaises(Exception):
                srv_bad.start()
            self.assertIsNone(srv_bad._httpd)

            # P0-2: isolated _default_run_owner_review runner strips admin token and exposes only ro_tok
            runner = trig._make_isolated_pre_review_runner("ro-secret-token", {"GH_TOKEN": "admin-secret", "GITHUB_TOKEN": "admin-secret", "AIMBA_PRE_REVIEW_ONLY_GH_TOKEN": "ro-secret-token"})
            probe_code = (
                "import dataclasses, json, os, sys; from pathlib import Path; "
                "d = json.loads(sys.stdin.read()); "
                "assert os.environ.get('GH_TOKEN') == 'ro-secret-token', os.environ.get('GH_TOKEN'); "
                "assert os.environ.get('GITHUB_TOKEN') == 'ro-secret-token', os.environ.get('GITHUB_TOKEN'); "
                "assert 'AIMBA_PRE_REVIEW_ONLY_GH_TOKEN' not in os.environ; "
                "print(d['sentinel'] + json.dumps({'ok': True, 'outcome': {'status': 'passed', 'summary': 'isolated-ok'}}), flush=True)"
            )
            with mock.patch.object(trig, "_ISOLATED_REVIEW_RUNNER", probe_code):
                out = runner(REPO_RO, {"number": 7}, eval_cmd="/bin/true", repo_root=root)
            self.assertEqual((out.status, out.summary), ("passed", "isolated-ok"))

            # BLOCKER-1: real unmocked ISOLATED_REVIEW_RUNNER must compile cleanly and run past syntax/import stage
            compile(pool.ISOLATED_REVIEW_RUNNER, "<isolated-review-runner>", "exec")
            with self.assertRaisesRegex(RuntimeError, "eval_cmd is not configured"):
                runner(REPO_RO, {"number": 7, "baseRefOid": "1" * 40, "headRefOid": "2" * 40}, eval_cmd="", repo_root=root)

            # P2-1 / P1-1: structured error propagation (incl. OwnerReviewProtocolBugError + tuple bug_diagnostics) + bounded timeout + cancel
            from owner_gate_state import OwnerReviewProtocolBugError, PreDispatchBudgetExhaustedError, TransientOwnerReviewError
            diag_code = (
                "import json, sys; d = json.loads(sys.stdin.read()); "
                "print(d['sentinel'] + json.dumps({'ok': True, 'outcome': {'status': 'passed', 'summary': 'ok', 'bug_diagnostics': [{'k': 'v'}]}}), flush=True)"
            )
            with mock.patch.object(trig, "_ISOLATED_REVIEW_RUNNER", diag_code):
                out_diag = runner(REPO_RO, {"number": 7}, eval_cmd="/bin/true", repo_root=root)
                self.assertIsInstance(out_diag.bug_diagnostics, tuple)
                self.assertEqual(out_diag.bug_diagnostics, ({"k": "v"},))

            bug_code = (
                "import json, sys; d = json.loads(sys.stdin.read()); "
                "print(d['sentinel'] + json.dumps({'ok': False, 'error_type': 'OwnerReviewProtocolBugError', 'error': 'bad-proto', 'bug_code': 'proto_x', 'pr_number': 7, 'bug_diagnostics': [{'d': 1}]}), flush=True); sys.exit(1)"
            )
            with mock.patch.object(trig, "_ISOLATED_REVIEW_RUNNER", bug_code):
                with self.assertRaises(OwnerReviewProtocolBugError) as bctx:
                    runner(REPO_RO, {"number": 7}, eval_cmd="/bin/true", repo_root=root)
                self.assertEqual(bctx.exception.bug_code, "proto_x")
                self.assertEqual(bctx.exception.bug_diagnostics, ({"d": 1},))

            for err_name, err_cls in (
                ("TransientOwnerReviewError", TransientOwnerReviewError),
                ("PreDispatchBudgetExhaustedError", PreDispatchBudgetExhaustedError),
                ("InterruptedError", InterruptedError),
            ):
                err_code = (
                    f"import json, sys; d = json.loads(sys.stdin.read()); "
                    f"print(d['sentinel'] + json.dumps({{'ok': False, 'error_type': {err_name!r}, 'error': 'sim-{err_name}'}}), flush=True); sys.exit(1)"
                )
                with mock.patch.object(trig, "_ISOLATED_REVIEW_RUNNER", err_code):
                    with self.assertRaises(err_cls):
                        runner(REPO_RO, {"number": 7}, eval_cmd="/bin/true", repo_root=root)
            with self.assertRaises(ValueError):
                trig._make_isolated_pre_review_runner("ro-secret-token", {"AIMBA_OWNER_GATE_PRE_REVIEW_TIMEOUT_SECONDS": "9999"})
            with self.assertRaises(InterruptedError):
                runner(REPO_RO, {"number": 7}, eval_cmd="/bin/true", repo_root=root, stop_requested_fn=lambda: True)

            # P2-2: _build_cli_dispatch_fn forwards env & AIMBA_REPO_PROFILES_DIR and fails closed without v2 sync_repo_dir
            cfg_cli = trig.OwnerGateHttpTriggerConfig(host="127.0.0.1", port=0, multi_repo_mode=True, profiles_dir=pdir)
            prof_ro = load_repo_profile(prof_path)
            seen_env: dict[str, Any] = {}
            with ShutdownSignalGuard(install_handlers=False) as g:
                dfn_missing = trig._build_cli_dispatch_fn(cfg_cli, eval_cmd="/bin/true", session_db=None, profiles={}, guard=g, env={"CUSTOM_K": "V"})
                with self.assertRaisesRegex(ValueError, "sync_repo_dir"):
                    dfn_missing(REPO_RO, 7, HEAD_SHA)
                dfn = trig._build_cli_dispatch_fn(cfg_cli, eval_cmd="/bin/true", session_db=None, profiles={REPO_RO.lower(): prof_ro}, guard=g, env={"CUSTOM_K": "V"})
                with mock.patch.object(trig, "dispatch_single_pr_owner_gate", side_effect=lambda **kw: seen_env.update(kw.get("env") or {}) or {"status": "ok"}):
                    dfn(REPO_RO, 7, HEAD_SHA)
            self.assertEqual(seen_env.get("CUSTOM_K"), "V")
            self.assertEqual(seen_env.get("AIMBA_REPO_PROFILES_DIR"), str(pdir))

    def test_pre_review_only_requires_distinct_token_and_suppresses_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            prof_path = _write_v2_profile(pdir, root / "state", repo=REPO_RO, enabled=False, pre_review_only=True, watchdog_enabled=False)
            prof = load_repo_profile(prof_path)
            pr_obj = {
                "number": 7, "title": "ro", "state": "OPEN", "isDraft": False,
                "baseRefName": "main", "baseRefOid": "b" * 40,
                "headRefName": "feat/x", "headRefOid": HEAD_SHA,
                "isCrossRepository": False, "author": {"login": "oahcom"}, "labels": [],
            }
            rerun_calls: list[Any] = []
            rm_calls: list[Any] = []
            slots_db = root / "eval_slots.sqlite3"
            # Missing AIMBA_PRE_REVIEW_ONLY_GH_TOKEN fails closed
            with self.assertRaises(Exception):
                trig.dispatch_single_pr_owner_gate(
                    repo=REPO_RO, pr_number=7, head_sha=HEAD_SHA, repo_root=root, eval_cmd="/bin/true",
                    profile=prof, eval_slots_db_path=slots_db,
                    env={"GH_TOKEN": "admin-tok"}, permission_verifier=lambda r, t: None,
                    fetch_pr_fn=lambda r, n: pr_obj, get_comments_fn=lambda r, n: [],
                    run_owner_review_fn=lambda *a, **kw: OwnerReviewOutcome(status="passed", summary="ok"),
                    post_comment_fn=lambda *a: None,
                    rerun_pr_gate_fn=lambda *a, **kw: rerun_calls.append(1) or 1,
                    remove_retry_label_fn=lambda *a: rm_calls.append(1),
                )
            # With distinct read-only token, write callbacks are forcibly suppressed
            res = trig.dispatch_single_pr_owner_gate(
                repo=REPO_RO, pr_number=7, head_sha=HEAD_SHA, repo_root=root, eval_cmd="/bin/true",
                profile=prof, eval_slots_db_path=slots_db,
                env={"GH_TOKEN": "admin-tok", "AIMBA_PRE_REVIEW_ONLY_GH_TOKEN": "ro-tok"},
                permission_verifier=lambda r, t: None,
                fetch_pr_fn=lambda r, n: pr_obj, get_comments_fn=lambda r, n: [],
                run_owner_review_fn=lambda *a, **kw: OwnerReviewOutcome(status="passed", summary="ok"),
                post_comment_fn=lambda *a: None,
                rerun_pr_gate_fn=lambda *a, **kw: rerun_calls.append(1) or 1,
                remove_retry_label_fn=lambda *a: rm_calls.append(1),
            )
            self.assertEqual(res["status"], "evaluated")
            self.assertEqual(rerun_calls, [])
            self.assertEqual(rm_calls, [])
            self.assertEqual(pool.list_active_eval_slots(slots_db), [])

    @unittest.skipUnless(os.name == "posix", "POSIX SIGTERM signal semantics required")
    def test_standalone_daemon_busy_sigterm_reaps_grandchild_and_releases_eval_slot(self) -> None:
        priv, jwk = _make_rsa()
        with tempfile.TemporaryDirectory() as td, _JWKSServer(jwk) as jwks_srv:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            _write_v2_profile(pdir, root / "state", repo=REPO_A, oidc_enabled=True)
            slots_db = root / "slots.sqlite3"
            jti_db = root / "jti.sqlite3"
            marker = root / "grandchild.pid"
            # Run real OwnerGateHttpTriggerServer + ShutdownSignalGuard in child process
            daemon_code = (
                "import json, sys, time; from pathlib import Path; "
                f"sys.path[:0] = [{str(_REPO_ROOT)!r}, {str(_CI_DIR)!r}]; "
                "from scripts.ci import owner_gate_http_trigger as t; "
                "from scripts.ci._release_train_turbo_helpers import emit_aimba_health_v1; "
                "from scripts.ci.owner_gate_state import OwnerReviewOutcome; "
                "from scripts.ci.release_train_signal_guard import ShutdownSignalGuard, run_cancellable_subprocess; "
                "from scripts.ci.repo_profile import load_all_repo_profiles; "
                "pdir, jwks_url, jti_db, slots_db, marker = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4]), Path(sys.argv[5]); "
                "gc_code = 'import subprocess, sys, time; from pathlib import Path; "
                "p = subprocess.Popen([sys.executable, \"-c\", \"import time; time.sleep(60)\"]); "
                "Path(sys.argv[1]).write_text(str(p.pid), encoding=\"utf-8\"); time.sleep(60)'; "
                "cfg = t.OwnerGateHttpTriggerConfig(host='127.0.0.1', port=0, jwks_url=jwks_url, multi_repo_mode=True, profiles_dir=pdir, jti_replay_db_path=jti_db, eval_slots_db_path=slots_db, stop_grace_seconds=5.0); "
                "profs = {p.repo.lower(): p for p in load_all_repo_profiles(pdir)}; "
                "pr_obj = {'number': 42, 'title': 't', 'state': 'OPEN', 'isDraft': False, 'baseRefName': 'main', 'baseRefOid': 'b'*40, 'headRefName': 'f', 'headRefOid': '3'*40, 'isCrossRepository': False, 'author': {'login': 'oahcom'}, 'labels': []}\n"
                "with ShutdownSignalGuard(cleanup_budget_seconds=5.0) as guard:\n"
                "    def _rev(*a, **kw):\n"
                "        run_cancellable_subprocess([sys.executable, '-c', gc_code, str(marker)], timeout=30.0, guard=guard)\n"
                "        return OwnerReviewOutcome(status='passed', summary='ok')\n"
                "    def _disp(r, n, s):\n"
                "        return t.dispatch_single_pr_owner_gate(repo=r, pr_number=n, head_sha=s, repo_root=pdir, eval_cmd='/bin/true', profile=profs[r.lower()], attempt_state_path=Path(profs[r.lower()].state_isolation.attempt_state_file), eval_slots_db_path=slots_db, stop_requested_fn=guard.is_cancelled, fetch_pr_fn=lambda *a: pr_obj, get_comments_fn=lambda *a: [], run_owner_review_fn=_rev, post_comment_fn=lambda *a: None, rerun_pr_gate_fn=lambda *a, **kw: 0, remove_retry_label_fn=lambda *a: None)\n"
                "    srv = t.OwnerGateHttpTriggerServer(cfg, dispatch_fn=_disp, profiles=profs)\n"
                "    srv.start()\n"
                "    emit_aimba_health_v1('ready')\n"
                "    print('PORT:' + str(srv.server_address[1]), flush=True)\n"
                "    try:\n"
                "        while not guard.is_cancelled(): time.sleep(0.05)\n"
                "    finally:\n"
                "        srv.stop(deadline_monotonic=time.monotonic() + guard.remaining_cleanup_budget())\n"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", daemon_code, str(pdir), jwks_srv.url, str(jti_db), str(slots_db), str(marker)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline().strip()
                err_tail = proc.stderr.read() if not line else ""
                self.assertTrue(line.startswith("[aimba-health-v1] "), f"unexpected stdout: {line!r} stderr={err_tail!r}")
                self.assertEqual(json.loads(line.removeprefix("[aimba-health-v1] "))["state"], "ready")
                port_line = proc.stdout.readline().strip()
                self.assertTrue(port_line.startswith("PORT:"), f"unexpected port line: {port_line!r}")
                port = int(port_line.removeprefix("PORT:"))
                tok = _mint_v2_oidc(priv, jti="jti-busy-sigterm")
                raw = json.dumps({"repo": REPO_A, "pr_number": 42, "head_sha": HEAD_SHA, "github_sha": GH_SHA}).encode("utf-8")
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("POST", "/v1/owner-gate/trigger", body=raw, headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Content-Length": str(len(raw))})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 202)
                conn.close()
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    if marker.exists() and pool.list_active_eval_slots(slots_db):
                        break
                    time.sleep(0.05)
                self.assertTrue(marker.exists(), "grandchild pid marker not written")
                gc_pid = int(marker.read_text(encoding="utf-8").strip())
                self.assertEqual(len(pool.list_active_eval_slots(slots_db)), 1)
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=10), 0)
                dead = False
                for _ in range(40):
                    try:
                        os.kill(gc_pid, 0)
                        time.sleep(0.05)
                    except ProcessLookupError:
                        dead = True
                        break
                self.assertTrue(dead, f"grandchild pid={gc_pid} still alive after SIGTERM")
                self.assertEqual(pool.list_active_eval_slots(slots_db), [])
                # P1-1: verify attempts.json has NO leaked in-progress reservation after busy SIGTERM
                att_path = root / "state" / REPO_A.replace("/", "__") / "attempts.json"
                if att_path.exists():
                    att_data = json.loads(att_path.read_text(encoding="utf-8"))
                    self.assertEqual(att_data.get("attempts", {}), {})
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_eval_slot_heartbeat_renews_active_lease(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eval_slots.sqlite3"
            cfg = pool.EvalPoolConfig(db_path=db, max_concurrency=1, wait_timeout_seconds=10, lease_seconds=30, poll_seconds=0.05)
            # With lease_seconds=30 and patched hb_interval or direct renew verification via _start_lease_heartbeat
            with pool.acquire_eval_slot(REPO_A, config=cfg) as lease:
                stop_evt = threading.Event()
                now_box = {"t": time.time() + 10.0}
                hb = pool._start_lease_heartbeat(
                    lease, lease_seconds=45.0, interval_seconds=0.05,
                    stop_event=stop_evt, stop_requested_fn=None, clock_fn=lambda: now_box["t"],
                )
                try:
                    time.sleep(0.2)
                    rows = pool.list_active_eval_slots(db)
                    self.assertEqual(len(rows), 1)
                    self.assertGreater(rows[0]["lease_expires_at"], lease.lease_expires_at)
                finally:
                    stop_evt.set()
                    hb.join(timeout=2.0)

    def test_eval_slot_heartbeat_signals_lease_lost_on_renew_failure(self) -> None:
        import sqlite3
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eval_slots.sqlite3"
            cfg = pool.EvalPoolConfig(db_path=db, max_concurrency=1, wait_timeout_seconds=10, lease_seconds=30, poll_seconds=0.05)
            with pool.acquire_eval_slot(REPO_A, config=cfg) as lease:
                lost = threading.Event()
                stop_evt = threading.Event()
                with mock.patch.object(pool, "renew_eval_slot", return_value=False):
                    hb = pool._start_lease_heartbeat(
                        lease, lease_seconds=30.0, interval_seconds=0.02,
                        stop_event=stop_evt, stop_requested_fn=None, clock_fn=time.time,
                        lease_lost_event=lost,
                    )
                    self.assertTrue(lost.wait(timeout=2.0))
                    stop_evt.set()
                    hb.join(timeout=2.0)
            orig_hb = pool._start_lease_heartbeat

            def _fast_hb(lease_obj, **kw):  # noqa: ANN001
                kw["interval_seconds"] = 0.02
                return orig_hb(lease_obj, **kw)

            with self.assertRaisesRegex(pool.EvalSlotError, "lease lost"):
                with mock.patch.object(pool, "renew_eval_slot", side_effect=sqlite3.OperationalError("database is locked")), \
                     mock.patch.object(pool, "_start_lease_heartbeat", side_effect=_fast_hb):
                    with pool.acquire_eval_slot(REPO_A, config=cfg) as active_lease:
                        # P2-1: active_lease.lease_lost must flip True INSIDE the block so stop_requested_fn aborts in-flight work.
                        self.assertTrue(active_lease.lease_lost.wait(timeout=2.0))

    def test_run_all_single_pr_forwards_remaining_budget_to_child_env(self) -> None:
        import _release_train_locking_helpers as lh
        captured: dict[str, Any] = {}

        def _fake_run(cmd: list[str], *, env: dict[str, str] | None = None, timeout: float = 0.0) -> Any:
            captured["env"] = env
            captured["timeout"] = timeout
            return mock.Mock(returncode=0, stdout='{"status":"ok"}', stderr="")

        with mock.patch("release_train_signal_guard.run_cancellable_subprocess", side_effect=_fake_run):
            res = lh._default_run_single_pr_subprocess(REPO_A, "/tmp/a.lock", dry_run=True, session_db=None, timeout_seconds=120.0, profiles_dir="/custom/profiles")
        self.assertEqual(res, {"status": "ok"})
        self.assertEqual(captured["env"][lh.SINGLE_PR_REMAINING_BUDGET_ENV], "120.0")
        self.assertEqual(captured["env"]["AIMBA_REPO_PROFILES_DIR"], "/custom/profiles")

        # Verify run_single_pr_squash parses AIMBA_SINGLE_PR_REMAINING_BUDGET_SECONDS and rejects invalid values
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            prof_path = _write_v2_profile(pdir, root / "state", repo=REPO_A, enabled=True)
            doc = json.loads(prof_path.read_text(encoding="utf-8"))
            doc["governance_flags"]["auto_squash_merge"] = True
            doc["post_merge_deploy"]["deploy_service"] = "so-mcp"
            doc["post_merge_deploy"]["circuit_breaker_path"] = str(root / "state" / "cb.json")
            prof_path.write_text(json.dumps(doc), encoding="utf-8")
            with mock.patch.dict(os.environ, {lh.SINGLE_PR_REMAINING_BUDGET_ENV: "9999"}):
                with self.assertRaises(ValueError):
                    sp.run_single_pr_squash(REPO_A, profiles_dir=pdir)
            with mock.patch.dict(os.environ, {"AIMBA_REPO_PROFILES_DIR": str(pdir)}):
                self.assertIsNotNone(rl.resolve_optional_repo_profile(REPO_A))


class TestMultiRepoCliAndP3Fixes(unittest.TestCase):
    def test_ensure_locks_all_and_run_all_single_pr_round_robin_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            _write_v2_profile(pdir, root / "state", repo=REPO_A, enabled=True, watchdog_enabled=True)
            _write_v2_profile(pdir, root / "state", repo=REPO_B, enabled=True, watchdog_enabled=True)
            _write_v2_profile(pdir, root / "state", repo=REPO_RO, enabled=False, pre_review_only=True, watchdog_enabled=False)
            rot = root / "rotation.json"

            seen_pdirs: list[tuple[str | None, Any, str | None]] = []

            def _locks(repo: str, *, lock_file: str, profile: Any = None, profiles_dir: Any = None) -> dict[str, Any]:
                seen_pdirs.append((str(profiles_dir) if profiles_dir is not None else None, getattr(profile, "repo", None), os.environ.get("AIMBA_REPO_PROFILES_DIR")))
                if repo == REPO_A:
                    raise RuntimeError("boom-a")
                return {"status": "reconciled", "lock_file": lock_file}

            lres = rl.ensure_locks_all(profiles_dir=pdir, ensure_locks_fn=_locks)
            self.assertEqual(lres["failed_count"], 1)
            self.assertEqual(lres["status"], "partial_failure")
            self.assertEqual(seen_pdirs, [(str(pdir), REPO_A, None), (str(pdir), REPO_B, None)])
            self.assertIsNone(os.environ.get("AIMBA_REPO_PROFILES_DIR"))
            self.assertTrue(any(s["repo"] == REPO_RO for s in lres["skipped"]))

            seen1: list[str] = []

            def _run1(repo: str, lf: str, **_kw: Any) -> dict[str, Any]:
                seen1.append(repo)
                if repo == REPO_A:
                    raise RuntimeError("repo-a-err")
                return {"status": "no_eligible_prs"}

            r1 = rl.run_all_single_pr(profiles_dir=pdir, rotation_state_file=rot, run_repo_fn=_run1)
            self.assertEqual(seen1, [REPO_A, REPO_B])
            self.assertEqual(r1["failed_count"], 1)
            self.assertTrue(any(s["repo"] == REPO_RO and s["reason"] == "forbidden_repo" for s in r1["skipped"]))
            # Round-Robin cursor persisted last_repo=REPO_B -> next cycle starts at REPO_A; manually set REPO_A -> next starts at REPO_B
            rot.write_text(json.dumps({"last_repo": REPO_A}), encoding="utf-8")
            seen2: list[str] = []
            r2 = rl.run_all_single_pr(profiles_dir=pdir, rotation_state_file=rot, run_repo_fn=lambda r, lf, **_k: (seen2.append(r), {"ok": True})[1])
            self.assertEqual(seen2, [REPO_B, REPO_A])
            self.assertEqual(r2["failed_count"], 0)

    def test_pr_gate_rejects_invalid_github_sha(self) -> None:
        args = mock.Mock(
            repo=REPO_A, pr_number=1, head_sha=HEAD_SHA, github_sha="not-a-sha",
            verifier_url="https://ops.example.test", oidc_audience="aud",
            github_api_url="https://api.github.com", timeout=5, allow_insecure_localhost=False,
        )
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "t", "ACTIONS_ID_TOKEN_REQUEST_URL": "https://x", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "r"}):
            with mock.patch.object(pr_gate, "_comments") as mock_comments:
                with self.assertRaises(pr_gate.GateError) as ctx:
                    pr_gate.verify(args)
                self.assertEqual(str(ctx.exception), "GITHUB_SHA_INVALID")
                self.assertEqual(mock_comments.call_count, 0)

    def test_batch_selection_governance_path_verifier_blocks_protected(self) -> None:
        pr = sel.CandidatePR(
            number=11, title="t", body="", head_sha=HEAD_SHA, base_branch="release/2026-12-28",
            is_draft=False, labels=[], checks={"c": "success"}, comments=[], created_at="2026-12-28T00:00:00Z",
        )
        elig, skipped = sel.select_eligible_prs(
            [pr], required=("c",), require_review_evidence=False, require_linked_issue=False,
            governance_path_verifier=lambda _p: (False, "blocked_governance_path:.github/workflows/ci.yml"),
        )
        self.assertEqual(elig, [])
        self.assertEqual(skipped, [(11, "blocked_governance_path:.github/workflows/ci.yml")])

    def test_p3_relock_with_deploy_deferred_reason_and_cancellable_governance_git(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cb = Path(td) / "cb.json"
            prof = mock.Mock()
            prof.post_merge_deploy.deploy_service = "so-mcp"
            cand = sp._Cand(5, HEAD_SHA, "2026-12-28T00:00:00Z", "main", False, frozenset(), True, "clean")
            with self.assertRaisesRegex(RuntimeError, "deploy_deferred=insufficient_deploy_budget"):
                sp._finalize_merge_and_deploy(
                    REPO_A, cand, prof, cb,
                    merged_sha=GH_SHA, merge_exc=None, merge_fallback_exc=None,
                    relock_exc=RuntimeError("relock boom"), is_hf=False, sk_out=[],
                    deploy_runner_fn=None, cycle_deadline=100.0, clock_fn=lambda: 90.0,
                    min_deploy_budget_seconds=360.0,
                )
            cb_obj = json.loads(cb.read_text(encoding="utf-8"))
            self.assertIn("insufficient_deploy_budget", str(cb_obj.get("deploy_deferred_reason") or ""))

        # P2-1: _run_git_bytes uses raw binary mode (text=False) preserving CRLF and non-UTF-8 bytes under active ShutdownSignalGuard
        with ShutdownSignalGuard(install_handlers=False):
            with mock.patch("scripts.ci.release_train_signal_guard.run_cancellable_subprocess") as mock_rcs:
                mock_rcs.return_value = mock.Mock(returncode=0, stdout=b"bad\r\n\xffname", stderr=b"")
                raw = gpg._run_git_bytes(["status"], cwd=Path(tempfile.gettempdir()), timeout=5.0)
                self.assertIs(mock_rcs.call_args.kwargs.get("text"), False)
                self.assertEqual(raw, b"bad\r\n\xffname")

        with ShutdownSignalGuard(install_handlers=False) as guard:
            guard.request_cancel()
            with self.assertRaises(BaseException):
                gpg._run_git_bytes(["status"], cwd=Path(tempfile.gettempdir()), timeout=5.0)


class TestPr1dAuditFixRegressions(unittest.TestCase):
    def test_p0_3_single_pr_eligibility_state_isolation_enabled_gate_and_single_repo_jti(self) -> None:
        import http.client
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            p_disabled = load_repo_profile(_write_v2_profile(pdir, root / "d", repo="oahcom/dis-svc", enabled=False, pre_review_only=False, watchdog_enabled=False))
            p_en = load_repo_profile(_write_v2_profile(pdir, root / "e", repo="oahcom/en-svc", enabled=True, pre_review_only=False, watchdog_enabled=False))
            p_ro = load_repo_profile(_write_v2_profile(pdir, root / "r", repo=REPO_RO, enabled=False, pre_review_only=True, watchdog_enabled=False))
            base_pr = {
                "number": 9, "title": "t", "state": "OPEN", "isDraft": False, "baseRefName": "main",
                "baseRefOid": "b" * 40, "headRefName": "feat/x", "headRefOid": HEAD_SHA,
                "isCrossRepository": False, "author": {"login": "oahcom"}, "labels": [],
            }
            # 1) single_pr_squash rejects blocking labels and untrusted author (does not short-circuit True)
            trusted = frozenset({"oahcom"})
            self.assertTrue(trig._is_dispatch_pr_eligible(base_pr, clean_repo=p_en.repo, profile=p_en, trusted=trusted, active_release_branch=None, current_cst_date_fn=lambda: "2026-12-28"))
            for bad_lbl in ("do-not-merge", "owner-reject", "needs-owner-triage"):
                self.assertFalse(trig._is_dispatch_pr_eligible({**base_pr, "labels": [{"name": bad_lbl}]}, clean_repo=p_en.repo, profile=p_en, trusted=trusted, active_release_branch=None, current_cst_date_fn=lambda: "2026-12-28"))
            self.assertFalse(trig._is_dispatch_pr_eligible({**base_pr, "author": {"login": "stranger"}}, clean_repo=p_en.repo, profile=p_en, trusted=trusted, active_release_branch=None, current_cst_date_fn=lambda: "2026-12-28"))

            # 2) dispatch_single_pr_owner_gate uses eff_prof.state_isolation.attempt_state_file when profile kwarg is omitted
            seen_inflight: list[Path] = []
            def _spy_inflight(r: str, n: int, s: str, *, attempt_state_path: Path) -> bool:
                seen_inflight.append(attempt_state_path)
                return True
            with mock.patch.object(trig, "resolve_optional_repo_profile", return_value=p_en), \
                 mock.patch.object(trig, "is_owner_gate_inflight", side_effect=_spy_inflight):
                out = trig.dispatch_single_pr_owner_gate(repo=p_en.repo, pr_number=9, head_sha=HEAD_SHA, repo_root=root, eval_cmd="/bin/true")
            self.assertEqual(out["status"], "in_progress")
            self.assertEqual(seen_inflight, [Path(p_en.state_isolation.attempt_state_file)])

            # 3) disabled non-pre_review_only repo rejected; pre_review_only allowed
            priv, jwk = _make_rsa()
            with _JWKSServer(jwk) as jwks_srv:
                cfg = trig.OwnerGateHttpTriggerConfig(jwks_url=jwks_srv.url, multi_repo_mode=True, profiles_dir=pdir, jti_replay_db_path=root / "jti.sqlite3")
                jwks = trig.JWKSCache(jwks_srv.url)
                tok_dis = _mint_v2_oidc(priv, repo="oahcom/dis-svc", pr_num=9, jti="j-dis")
                with self.assertRaises(trig.OIDCError) as ctx_d:
                    trig.verify_oidc_token(tok_dis, cfg, jwks, profile=p_disabled, payload_github_sha=GH_SHA)
                self.assertEqual(ctx_d.exception.code, "OIDC_REPO_NOT_ENABLED")
                tok_ro = _mint_v2_oidc(priv, repo=REPO_RO, pr_num=9, jti="j-ro")
                _, pr_ro = trig.verify_oidc_token(tok_ro, cfg, jwks, profile=p_ro, payload_github_sha=GH_SHA)
                self.assertEqual(pr_ro, 9)

                # 4) single-repo server enables jti_store and rejects replayed jti
                sr_cfg = trig.OwnerGateHttpTriggerConfig(host="127.0.0.1", port=0, jwks_url=jwks_srv.url, multi_repo_mode=False, jti_replay_db_path=root / "sr_jti.sqlite3")
                sr_srv = trig.OwnerGateHttpTriggerServer(sr_cfg, dispatch_fn=lambda *a: {"status": "ok"}, attempt_state_path=root / "sr_att.json")
                self.assertIsNotNone(sr_srv.jti_store)
                sr_srv.start()
                try:
                    exp = int(time.time()) + 300
                    sr_tok = jwt.encode(
                        {
                            "iss": trig.ISSUER, "aud": sr_cfg.audience, "iat": exp - 300, "nbf": exp - 305, "exp": exp,
                            "jti": "sr-replay-1", "repository": sr_cfg.allowed_repository, "repository_owner": sr_cfg.allowed_owner,
                            "job_workflow_ref": f"{sr_cfg.allowed_repository}/{sr_cfg.allowed_workflow_path}@refs/pull/4527/merge",
                        },
                        priv, algorithm="RS256", headers={"kid": jwk["kid"], "typ": "JWT"},
                    )
                    body = json.dumps({"repo": sr_cfg.allowed_repository, "pr_number": 4527, "head_sha": HEAD_SHA}).encode("utf-8")
                    hdrs = {"Authorization": f"Bearer {sr_tok}", "Content-Type": "application/json", "Content-Length": str(len(body))}
                    c1 = http.client.HTTPConnection(*sr_srv.server_address, timeout=5)
                    c1.request("POST", "/v1/owner-gate/trigger", body=body, headers=hdrs); r1 = c1.getresponse(); r1.read(); c1.close()
                    c2 = http.client.HTTPConnection(*sr_srv.server_address, timeout=5)
                    c2.request("POST", "/v1/owner-gate/trigger", body=body, headers=hdrs); r2 = c2.getresponse(); d2 = json.loads(r2.read()); c2.close()
                    self.assertEqual(r1.status, 202)
                    self.assertEqual((r2.status, d2["error"]), (401, "OIDC_TOKEN_REPLAYED"))
                finally:
                    sr_srv.stop()

    def test_p0_4_load_required_checks_forwards_profile_and_refuses_amba_fallback(self) -> None:
        from scripts.ci import _release_train_turbo_helpers as rth, release_train_locking as rtl, release_train_main_sync as rtms, release_train_preflight as rtp, release_train_stages as rts
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            prof = load_repo_profile(_write_v2_profile(pdir, root / "s", repo="oahcom/custom-svc", enabled=True, pre_review_only=False, watchdog_enabled=False))
            seen: list[tuple[Any, ...]] = []
            def _fake_load(rr: Path | None = None, *, profile: Any = None, default_branch: str = "main") -> tuple[str, ...]:
                seen.append((rr, profile, default_branch))
                return ("custom-ci",)
            self.assertEqual(rtl._load_checks_with_repo_root(_fake_load, root, prof, "custom-main"), ("custom-ci",))
            self.assertEqual(seen[-1], (root, prof, "custom-main"))
            with self.assertRaises(RuntimeError):
                rtl._load_checks_with_repo_root(lambda rr: ("amba",), root, prof, "main")
            fake_rt = mock.Mock()
            fake_rt.load_required_checks.side_effect = _fake_load
            self.assertEqual(rts._load_pre_clone_checks(fake_rt, prof, "main"), ("custom-ci",))
            self.assertEqual(seen[-1][1], prof)
            with mock.patch.object(rtl, "resolve_optional_repo_profile", return_value=prof), \
                 mock.patch.object(rtms, "load_required_checks", side_effect=_fake_load):
                self.assertEqual(rtms._resolve_sync_required_checks(root, None, "main", repo=prof.repo), ["custom-ci"])
                self.assertEqual(seen[-1], (root, prof, "main"))
            fake_gh = mock.Mock()
            fake_gh.branch_exists.return_value = True
            with mock.patch.object(rtl, "resolve_optional_repo_profile", return_value=prof), \
                 mock.patch("scripts.ci.release_train_selection.load_required_checks", side_effect=_fake_load):
                rth._reconcile_active_release_protection(prof.repo, "release/2026-12-28-p04", root, gh_cli_factory=lambda *a, **kw: fake_gh)
                self.assertEqual(seen[-1], (root, prof, "main"))
                fake_gh.reconcile_integration_release_protection.assert_called_once_with("release/2026-12-28-p04", ("custom-ci",), locked=False)
            # preflight contract check passes AMBA profile explicitly (copy config tree if worktree .git uses Windows gitdir under WSL)
            repo_root = Path(__file__).resolve().parents[2]
            git_file = repo_root / ".git"
            if git_file.is_file() and ":/" in git_file.read_text(encoding="utf-8", errors="ignore"):
                import shutil
                stage = root / "stage_repo"
                shutil.copytree(repo_root / "scripts" / "ci" / "config", stage / "scripts" / "ci" / "config")
                res = rtp.run_ci_contract_check(stage)
            else:
                res = rtp.run_ci_contract_check(repo_root)
            self.assertTrue(res["ok"])

    def test_profiles_dir_env_unification_legacy_alias_and_conflict(self) -> None:
        import io
        from contextlib import redirect_stderr
        self.assertEqual(trig.PROFILES_DIR_ENV, "AIMBA_REPO_PROFILES_DIR")
        self.assertEqual(trig.LEGACY_PROFILES_DIR_ENV, "AIMBA_OWNER_GATE_PROFILES_DIR")

        # 1. Canonical AIMBA_REPO_PROFILES_DIR enables multi_repo_mode without deprecation warning.
        buf1 = io.StringIO()
        with redirect_stderr(buf1):
            cfg1 = trig.OwnerGateHttpTriggerConfig.from_env({"AIMBA_REPO_PROFILES_DIR": "/opt/profiles"})
        self.assertTrue(cfg1.multi_repo_mode)
        self.assertEqual(cfg1.profiles_dir, Path("/opt/profiles"))
        self.assertEqual(buf1.getvalue(), "")

        # 2. Legacy AIMBA_OWNER_GATE_PROFILES_DIR remains compatible with deprecation warning.
        buf2 = io.StringIO()
        with redirect_stderr(buf2):
            cfg2 = trig.OwnerGateHttpTriggerConfig.from_env({"AIMBA_OWNER_GATE_PROFILES_DIR": "/legacy/profiles"})
        self.assertTrue(cfg2.multi_repo_mode)
        self.assertEqual(cfg2.profiles_dir, Path("/legacy/profiles"))
        self.assertIn("AIMBA_OWNER_GATE_PROFILES_DIR is deprecated", buf2.getvalue())

        # 3. Both set to equal values succeeds silently; conflicting values fail closed.
        buf3 = io.StringIO()
        with redirect_stderr(buf3):
            cfg3 = trig.OwnerGateHttpTriggerConfig.from_env({
                "AIMBA_REPO_PROFILES_DIR": "/same/profiles",
                "AIMBA_OWNER_GATE_PROFILES_DIR": "/same/profiles",
            })
        self.assertEqual(cfg3.profiles_dir, Path("/same/profiles"))
        self.assertEqual(buf3.getvalue(), "")
        with self.assertRaises(ValueError) as ctx:
            trig.OwnerGateHttpTriggerConfig.from_env({
                "AIMBA_REPO_PROFILES_DIR": "/canonical/profiles",
                "AIMBA_OWNER_GATE_PROFILES_DIR": "/legacy/profiles",
            })
        self.assertIn("conflicting AIMBA_REPO_PROFILES_DIR", str(ctx.exception))

    def test_stage2_l0_multi_repo_v1_amba_legacy_bridge_and_v2_isolation(self) -> None:
        priv, jwk = _make_rsa()
        amba = "oahcom/AiMemoryBrainArchitecture"
        other_v1 = "oahcom/legacy-other"
        with tempfile.TemporaryDirectory() as td, _JWKSServer(jwk) as jwks_srv:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            _write_v2_profile(pdir, root / "state", repo=REPO_A, oidc_enabled=True)
            for repo_slug, en in ((amba, True), (other_v1, True)):
                slug = repo_slug.replace("/", "__")
                sr = root / "state" / slug
                sr.mkdir(parents=True, exist_ok=True)
                (pdir / f"{slug}.json").write_text(json.dumps({
                    "schema_version": 1, "repo": repo_slug, "enabled": en, "default_branch": "main",
                    "merge_strategy": {"mode": "daily_batch_ff", "target_branch_pattern": r"^release/", "max_diff_bytes": None, "max_commits_per_batch": 10, "require_linked_issue": False},
                    "review_gate": {"provider": "owner_gate_and_review_evidence", "owners_config_path": "scripts/ci/config/release-owners.json", "eval_provider": None, "require_review_evidence": True, "clean_review_rounds": 0, "reviews_per_round": 0, "gemini_hmac_key_path": None, "baseline_mode": "aimba_digest", "trusted_logins": ["oahcom"]},
                    "required_ci": {"source": "repo_origin_main_file", "file_path": "scripts/ci/config/main-required-contexts.json", "checks": []},
                    "branch_protection": {"lock_main": True, "watchdog_enabled": False, "strict_status_checks": False, "enforce_admins": True, "allow_force_pushes": False, "allow_deletions": False, "required_linear_history": False, "required_conversation_resolution": False, "reconcile_daily_release_branches": False},
                    "post_merge_deploy": {"deploy_service": None, "circuit_breaker_path": None, "deploy_unit_globs": [], "lockfile_globs": []},
                    "state_isolation": {"lock_file": str(sr / "t.lock"), "status_file": str(sr / "s.json"), "attempt_state_file": str(sr / "a.json")},
                    "hotfix_priority": {"enabled": False, "label": "priority:p0-hotfix", "trusted_only": True},
                }), encoding="utf-8")
            dispatched: list[tuple[str, int, str]] = []
            cfg = trig.OwnerGateHttpTriggerConfig(
                host="127.0.0.1", port=0, jwks_url=jwks_srv.url,
                allowed_repository=amba, allowed_owner="oahcom",
                allowed_workflow_path=".github/workflows/owner-gate-oidc-trigger.yml",
                multi_repo_mode=True, profiles_dir=pdir,
                jti_replay_db_path=root / "jti.sqlite3", eval_slots_db_path=root / "slots.sqlite3",
            )
            srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=lambda r, n, s: (dispatched.append((r, n, s)), {"status": "evaluated"})[1])
            srv.start()
            try:
                host, port = srv.server_address
                now = int(time.time())

                def _post(tok: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
                    raw = json.dumps(body).encode("utf-8")
                    conn = http.client.HTTPConnection(host, port, timeout=5)
                    conn.request("POST", "/v1/owner-gate/trigger", body=raw, headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Content-Length": str(len(raw))})
                    resp = conn.getresponse()
                    out = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    return resp.status, out

                # 1. Legacy v1 AMBA without github_sha succeeds & enforces jti replay; missing jti -> 401
                amba_no_jti = jwt.encode({
                    "iss": trig.ISSUER, "aud": cfg.audience, "iat": now, "nbf": now - 5, "exp": now + 300,
                    "repository": amba, "repository_owner": "oahcom",
                    "job_workflow_ref": f"{amba}/.github/workflows/owner-gate-oidc-trigger.yml@refs/pull/5017/merge",
                }, priv, algorithm="RS256", headers={"kid": "pr1d-kid-1", "typ": "JWT"})
                st_nj, b_nj = _post(amba_no_jti, {"repo": amba, "pr_number": 5017, "head_sha": HEAD_SHA})
                self.assertEqual((st_nj, b_nj["error"]), (401, "OIDC_TOKEN_INVALID"))
                amba_tok = jwt.encode({
                    "iss": trig.ISSUER, "aud": cfg.audience, "iat": now, "nbf": now - 5, "exp": now + 300,
                    "jti": "amba-jti-1", "repository": amba, "repository_owner": "oahcom",
                    "job_workflow_ref": f"{amba}/.github/workflows/owner-gate-oidc-trigger.yml@refs/pull/5017/merge",
                }, priv, algorithm="RS256", headers={"kid": "pr1d-kid-1", "typ": "JWT"})
                st1, b1 = _post(amba_tok, {"repo": amba, "pr_number": 5017, "head_sha": HEAD_SHA})
                self.assertEqual((st1, b1["status"]), (202, "accepted"))
                st_rep, b_rep = _post(amba_tok, {"repo": amba, "pr_number": 5017, "head_sha": HEAD_SHA})
                self.assertEqual((st_rep, b_rep["error"]), (401, "OIDC_TOKEN_REPLAYED"))

                # 2. Non-allowed v1 repo CANNOT use legacy bridge (401 missing v2 claims / 403)
                other_tok = jwt.encode({
                    "iss": trig.ISSUER, "aud": cfg.audience, "iat": now, "nbf": now - 5, "exp": now + 300,
                    "jti": "other-jti-1", "repository": other_v1, "repository_owner": "oahcom",
                    "job_workflow_ref": f"{other_v1}/.github/workflows/owner-gate-oidc-trigger.yml@refs/pull/9/merge",
                }, priv, algorithm="RS256", headers={"kid": "pr1d-kid-1", "typ": "JWT"})
                st_o, b_o = _post(other_tok, {"repo": other_v1, "pr_number": 9, "head_sha": HEAD_SHA})
                self.assertEqual((st_o, b_o["error"]), (401, "OIDC_TOKEN_INVALID"))

                # 3. v2 repo CANNOT bypass github_sha / workflow_ref via v1 bridge
                v2_short_tok = jwt.encode({
                    "iss": trig.ISSUER, "aud": cfg.audience, "iat": now, "nbf": now - 5, "exp": now + 300,
                    "jti": "v2-short-1", "repository": REPO_A, "repository_owner": "oahcom",
                    "job_workflow_ref": f"{REPO_A}/.github/workflows/owner-gate.yml@refs/pull/42/merge",
                }, priv, algorithm="RS256", headers={"kid": "pr1d-kid-1", "typ": "JWT"})
                st_v2b, b_v2b = _post(v2_short_tok, {"repo": REPO_A, "pr_number": 42, "head_sha": HEAD_SHA})
                self.assertEqual((st_v2b, b_v2b["error"]), (401, "OIDC_TOKEN_INVALID"))

                # 4. Strict v2 repo with full claims still works alongside v1 AMBA
                v2_tok = _mint_v2_oidc(priv, repo=REPO_A, pr_num=42, jti="v2-full-1")
                st_v2, b_v2 = _post(v2_tok, {"repo": REPO_A, "pr_number": 42, "head_sha": HEAD_SHA, "github_sha": GH_SHA})
                self.assertEqual((st_v2, b_v2["status"]), (202, "accepted"))
            finally:
                srv.stop()

    def test_stage2_l0_cli_dispatch_auto_clones_v2_pre_review_and_v1_amba(self) -> None:
        from scripts.ci import _release_train_turbo_helpers as rth
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            prof_path = _write_v2_profile(pdir, root / "s", repo=REPO_A, oidc_enabled=True)
            raw_prof = json.loads(prof_path.read_text(encoding="utf-8"))
            raw_prof["review_gate"]["owners_config_path"] = ".ai/owners/release-owners.json"
            prof_path.write_text(json.dumps(raw_prof), encoding="utf-8")
            prof_a = load_repo_profile(prof_path)
            prof_ro = load_repo_profile(_write_v2_profile(pdir, root / "s", repo=REPO_RO, enabled=False, pre_review_only=True, oidc_enabled=True, watchdog_enabled=False))
            amba = "oahcom/AiMemoryBrainArchitecture"
            sr = root / "s" / "amba"
            sr.mkdir(parents=True, exist_ok=True)
            amba_path = pdir / "oahcom__AiMemoryBrainArchitecture.json"
            amba_path.write_text(json.dumps({
                "schema_version": 1, "repo": amba, "enabled": True, "default_branch": "main",
                "merge_strategy": {"mode": "daily_batch_ff", "target_branch_pattern": r"^release/", "max_diff_bytes": None, "max_commits_per_batch": 10, "require_linked_issue": False},
                "review_gate": {"provider": "owner_gate_and_review_evidence", "owners_config_path": "scripts/ci/config/release-owners.json", "eval_provider": None, "require_review_evidence": True, "clean_review_rounds": 0, "reviews_per_round": 0, "gemini_hmac_key_path": None, "baseline_mode": "aimba_digest", "trusted_logins": ["oahcom"]},
                "required_ci": {"source": "repo_origin_main_file", "file_path": "scripts/ci/config/main-required-contexts.json", "checks": []},
                "branch_protection": {"lock_main": True, "watchdog_enabled": False, "strict_status_checks": False, "enforce_admins": True, "allow_force_pushes": False, "allow_deletions": False, "required_linear_history": False, "required_conversation_resolution": False, "reconcile_daily_release_branches": False},
                "post_merge_deploy": {"deploy_service": None, "circuit_breaker_path": None, "deploy_unit_globs": [], "lockfile_globs": []},
                "state_isolation": {"lock_file": str(sr / "t.lock"), "status_file": str(sr / "s.json"), "attempt_state_file": str(sr / "a.json")},
                "hotfix_priority": {"enabled": False, "label": "priority:p0-hotfix", "trusted_only": True},
            }), encoding="utf-8")
            prof_amba = load_repo_profile(amba_path)
            cfg = trig.OwnerGateHttpTriggerConfig(multi_repo_mode=True, allowed_repository=amba, profiles_dir=pdir)
            calls: list[tuple[str, Any, Any, str | None, str | None]] = []

            def _fake_ensure(repo_slug: str, *, target_dir: Any = None, reference_repo: Any = None, env: Any = None, **_kw: Any) -> Path:
                calls.append((repo_slug, target_dir, reference_repo, (env or {}).get("GH_TOKEN"), (env or {}).get("AIMBA_GIT_REFERENCE_REPO")))
                return Path(target_dir) if target_dir else (root / "amba-sync")

            guard = ShutdownSignalGuard(install_handlers=False)
            base_env = {
                "GH_TOKEN": "ghp_main_secret_1234567890",
                "AIMBA_PRE_REVIEW_ONLY_GH_TOKEN": "ghp_ro_only_9876543210",
                "AIMBA_STATE_DIR": str(root / "state-dir"),
                "AIMBA_GIT_REFERENCE_REPO": "/var/lib/aimba-release-train/mirror.git",
            }
            seen_roots: list[tuple[str, Path]] = []
            with mock.patch.object(trig, "dispatch_single_pr_owner_gate", side_effect=lambda **kw: (seen_roots.append((kw["repo"], kw["repo_root"])), {"status": "evaluated"})[1]):
                fn = trig._build_cli_dispatch_fn(
                    cfg, eval_cmd="true", session_db=None,
                    profiles={REPO_A.lower(): prof_a, REPO_RO.lower(): prof_ro, amba.lower(): prof_amba},
                    guard=guard, env=base_env,
                )
                fn(REPO_A, 1, HEAD_SHA)
                fn(REPO_RO, 2, HEAD_SHA)
                fn(amba, 3, HEAD_SHA)
            self.assertEqual(seen_roots[0], (REPO_A, Path(prof_a.v2_ext.sync_repo_dir)))
            self.assertEqual(seen_roots[1], (REPO_RO, Path(prof_ro.v2_ext.sync_repo_dir)))
            self.assertEqual(seen_roots[2], (amba, root / "state-dir" / "aimba-sync-repo"))

            # Verify dispatch_single_pr_owner_gate auto-clones missing .git with isolated token for pre_review_only
            open_pr_main = {
                "number": 1, "title": "t", "state": "OPEN", "isDraft": False,
                "baseRefName": "main", "baseRefOid": "b" * 40, "headRefName": "feat/x", "headRefOid": HEAD_SHA,
                "isCrossRepository": False, "author": {"login": "oahcom"}, "labels": [],
            }
            open_pr_rel = dict(open_pr_main, baseRefName="release/2026-12-29")
            # Even when an empty/corrupt .git dir exists, _ensure_dispatch_repo_root must NOT skip ensure_managed_target_repo
            (Path(prof_a.v2_ext.sync_repo_dir) / ".git").mkdir(parents=True, exist_ok=True)
            with mock.patch.object(rth, "ensure_managed_target_repo", side_effect=_fake_ensure), \
                 mock.patch.object(trig, "resolve_repo_github_token", return_value="ghp_ro_only_9876543210"), \
                 mock.patch.object(trig, "evaluate_pr_owner_gate", return_value=trig.PRGateAction(1, HEAD_SHA, "skipped", "ok")):
                trig.dispatch_single_pr_owner_gate(
                    repo=REPO_A, pr_number=1, head_sha=HEAD_SHA, repo_root=Path(prof_a.v2_ext.sync_repo_dir),
                    eval_cmd="true", profile=prof_a, eval_slots_db_path=root / "slots.sqlite3", env=base_env,
                    fetch_pr_fn=lambda _r, _n: open_pr_main, get_comments_fn=lambda _r, _n: [],
                )
                trig.dispatch_single_pr_owner_gate(
                    repo=REPO_RO, pr_number=2, head_sha=HEAD_SHA, repo_root=Path(prof_ro.v2_ext.sync_repo_dir),
                    eval_cmd="true", profile=prof_ro, eval_slots_db_path=root / "slots.sqlite3", env=base_env,
                    permission_verifier=lambda _r, _t: None,
                    fetch_pr_fn=lambda _r, _n: open_pr_main, get_comments_fn=lambda _r, _n: [],
                )
                trig.dispatch_single_pr_owner_gate(
                    repo=amba, pr_number=3, head_sha=HEAD_SHA, repo_root=root / "state-dir" / "aimba-sync-repo",
                    eval_cmd="true", profile=prof_amba, eval_slots_db_path=root / "slots.sqlite3", env=base_env,
                    active_release_branch="release/2026-12-29",
                    fetch_pr_fn=lambda _r, _n: open_pr_rel, get_comments_fn=lambda _r, _n: [],
                )
            self.assertEqual(calls[0][:3], (REPO_A, Path(prof_a.v2_ext.sync_repo_dir), prof_a.v2_ext.git_mirror_path))
            self.assertIsNone(calls[0][4])  # AIMBA_GIT_REFERENCE_REPO stripped for v2 repo
            self.assertEqual(calls[1], (REPO_RO, Path(prof_ro.v2_ext.sync_repo_dir), prof_ro.v2_ext.git_mirror_path, "ghp_ro_only_9876543210", None))
            self.assertEqual(calls[2][:3], (amba, root / "state-dir" / "aimba-sync-repo", None))
            self.assertEqual(calls[2][4], "/var/lib/aimba-release-train/mirror.git")

    def test_v2_default_run_owner_review_loads_target_v3_owners_and_forwards_baseline_env(self) -> None:
        from scripts.ci import _pr_owner_gate_dispatch as disp
        from scripts.ci import pr_preflight_cli as pcli
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            prof_path = _write_v2_profile(pdir, root / "s", repo=REPO_A, oidc_enabled=True)
            raw_prof = json.loads(prof_path.read_text(encoding="utf-8"))
            raw_prof["review_gate"]["owners_config_path"] = ".ai/owners/release-owners.json"
            prof_path.write_text(json.dumps(raw_prof), encoding="utf-8")
            prof_a = load_repo_profile(prof_path)
            # Create a real target git repo with schema_version=3 .ai/owners/release-owners.json (NO 14-ai-development/)
            origin = root / "origin.git"
            repo_dir = root / "target"
            subprocess.run(["git", "init", "--bare", str(origin)], check=True, capture_output=True)
            subprocess.run(["git", "init", "-b", "main", str(repo_dir)], check=True, capture_output=True)
            for k, v in (("user.name", "t"), ("user.email", "t@e.local")):
                subprocess.run(["git", "-C", str(repo_dir), "config", k, v], check=True, capture_output=True)
            (repo_dir / ".ai" / "owners").mkdir(parents=True)
            (repo_dir / ".ai" / "owners" / "a.md").write_text("# Owner A prompt\nReview scripts.\n", encoding="utf-8")
            (repo_dir / ".ai" / "owners" / "b.md").write_text("# Owner B prompt\nReview docs.\n", encoding="utf-8")
            (repo_dir / ".ai" / "owners" / "release-owners.json").write_text(json.dumps({
                "schema_version": 3, "repo": REPO_A, "chief_owner": "A",
                "owners": {
                    "A": {"role": "Chief", "is_chief_owner": True, "cross_cutting": False, "path_prefixes": ["src/"], "root_files": ["README.md"], "prompt_path": ".ai/owners/a.md"},
                    "B": {"role": "Docs", "is_chief_owner": False, "cross_cutting": False, "path_prefixes": ["docs/"], "root_files": [], "prompt_path": ".ai/owners/b.md"},
                },
            }), encoding="utf-8")
            (repo_dir / "docs").mkdir()
            (repo_dir / "docs" / "note.md").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo_dir), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "base"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "remote", "add", "origin", str(origin)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "push", "origin", "main"], check=True, capture_output=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()
            subprocess.run(["git", "-C", str(repo_dir), "checkout", "-b", "feat/pr7"], check=True, capture_output=True)
            (repo_dir / "docs" / "note.md").write_text("updated\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo_dir), "commit", "-am", "pr7"], check=True, capture_output=True)
            head_sha = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True).strip()
            subprocess.run(["git", "-C", str(repo_dir), "push", "origin", f"HEAD:refs/pull/7/head"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo_dir), "checkout", "main"], check=True, capture_output=True)

            captured: dict[str, Any] = {}
            def _fake_dispatch(plan: Mapping[str, Any], **kw: Any) -> dict[str, Any]:
                captured["plan"] = plan
                captured["kw"] = kw
                return {"owner_B": {"owner": "B", "returncode": 0, "validation_ok": True, "verdict": "APPROVE", "verified_conversation_id": "conv-v3-1", "is_bug": False, "summary": "ok"}}

            from scripts.ci import pr_owner_gate as pog
            pr_obj = {"number": 7, "title": "test", "baseRefName": "main", "baseRefOid": base_sha, "headRefOid": head_sha}
            with mock.patch("scripts.ci.release_train_locking.resolve_optional_repo_profile", return_value=prof_a), \
                 mock.patch.object(pog, "_gh_api_paginate_list", return_value=[{"filename": "docs/note.md"}]), \
                 mock.patch.object(disp, "_gh_api_paginate_list", return_value=[{"filename": "docs/note.md"}]), \
                 mock.patch.object(pcli, "check_reusable_owner_receipts", return_value={}), \
                 mock.patch.object(pcli, "dispatch_preflight_prompts", side_effect=_fake_dispatch):
                outcome = disp._default_run_owner_review(REPO_A, pr_obj, eval_cmd="true", repo_root=repo_dir)
            self.assertEqual(outcome.status, "passed")
            self.assertEqual(captured["plan"]["chief_owner"], "A")
            self.assertIn("owner_B", captured["plan"]["prompts"])
            self.assertIn("全局多仓库发布列车会话契约", captured["plan"]["prompts"]["owner_B"]["prompt"])
            self.assertEqual(captured["kw"]["extra_env"], {
                "AIMBA_EXPECTED_REPO": prof_a.repo,
                "AIMBA_BASELINE_MODE": "repo_baseline",
                "AIMBA_BASELINE_DIGEST_PATH": prof_a.v2_ext.baseline_digest_path,
                "AIMBA_BASELINE_MAX_AGE_SECONDS": None if prof_a.v2_ext.baseline_max_age_seconds is None else str(prof_a.v2_ext.baseline_max_age_seconds),
            })


if __name__ == "__main__":
    unittest.main()
