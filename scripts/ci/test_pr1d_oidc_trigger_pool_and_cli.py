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
                self.assertIsNotNone(prof_a.v2_ext)
            finally:
                srv.stop()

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
    def test_standalone_daemon_emits_ready_and_exits_cleanly_on_sigterm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            _write_v2_profile(pdir, root / "state", repo=REPO_A, oidc_enabled=True)
            proc = subprocess.Popen(
                [
                    sys.executable, str(_CI_DIR / "owner_gate_http_trigger.py"),
                    "--host", "127.0.0.1", "--port", "0", "--multi-repo",
                    "--profiles-dir", str(pdir),
                    "--jti-db", str(root / "jti.sqlite3"),
                    "--eval-slots-db", str(root / "slots.sqlite3"),
                    "--stop-grace-seconds", "5",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                assert proc.stdout is not None
                line = proc.stdout.readline().strip()
                self.assertTrue(line.startswith("[aimba-health-v1] "), f"unexpected stdout: {line!r}")
                evt = json.loads(line.removeprefix("[aimba-health-v1] "))
                self.assertEqual(evt["state"], "ready")
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=10), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)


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

            def _locks(repo: str, *, lock_file: str) -> dict[str, Any]:
                if repo == REPO_A:
                    raise RuntimeError("boom-a")
                return {"status": "reconciled", "lock_file": lock_file}

            lres = rl.ensure_locks_all(profiles_dir=pdir, ensure_locks_fn=_locks)
            self.assertEqual(lres["failed_count"], 1)
            self.assertEqual(lres["status"], "partial_failure")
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

        with ShutdownSignalGuard(install_handlers=False) as guard:
            guard.request_cancel()
            with self.assertRaises(BaseException):
                gpg._run_git_bytes(["status"], cwd=Path(tempfile.gettempdir()), timeout=5.0)


if __name__ == "__main__":
    unittest.main()
