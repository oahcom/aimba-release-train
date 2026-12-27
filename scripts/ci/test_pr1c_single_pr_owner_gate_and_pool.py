"""PR 1C unit & integration tests: global eval concurrency pool, v2 single_pr_squash Owner Gate,
protected governance paths (single_pr + auto_merge), deploy budget guard, and repo baseline JSON."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_CI_DIR = _REPO_ROOT / "scripts" / "ci"
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import _eval_concurrency_pool as pool
import _release_train_auto_merge as auto_merge
import _single_pr_owner_gate as spog
import chatgpt_eval_dispatch as disp
import owner_gate_receipt_sig as sig_mod
import release_train_single_pr as sp
import repo_profile as rp
from _release_train_diff_fingerprint import format_owner_gate_receipt

REPO = "oahcom/chatgpt-session-ops"
OTHER_REPO = "oahcom/9router"
HEAD_SHA = "a" * 40
BASE_SHA = "b" * 40
MERGE_SHA = "c" * 40
CREATED_AT = "2026-12-20T00:00:00Z"


def _make_ed25519_keypair(td: Path) -> tuple[Path, str]:
    priv = td / "ed25519.key"
    pub = td / "ed25519.pub"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True, capture_output=True,
    )
    os.chmod(priv, 0o600)
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True, capture_output=True,
    )
    return priv, pub.read_text(encoding="utf-8")


def _write_v2_single_pr_profile(
    td: Path,
    *,
    repo: str = REPO,
    provider: str = "owner_gate_and_review_evidence",
    owners_config_path: str | None = "scripts/ci/config/release-owners.json",
    pre_review_only: bool = False,
    auto_squash_merge: bool = True,
    protected_paths: list[str] | None = None,
    deploy_service: str | None = "so-mcp",
) -> Path:
    pdir = td / "profiles"
    pdir.mkdir(parents=True, exist_ok=True)
    slug = repo.replace("/", "__")
    state_root = td / "state" / slug
    payload = {
        "schema_version": 2,
        "repo": repo,
        "enabled": True,
        "default_branch": "main",
        "pre_review_only": pre_review_only,
        "github_auth_mode": "readonly_comment_only" if pre_review_only else "default",
        "oidc_trigger": {
            "enabled": False,
            "caller_workflow_path": ".github/workflows/owner-gate.yml",
            "reusable_workflow_ref_prefix": "oahcom/aimba-release-train/.github/workflows/reusable-owner-gate-oidc.yml@",
        },
        "governance_flags": {
            "require_eleven_questions": False,
            "auto_squash_merge": auto_squash_merge,
        },
        "protected_governance_paths": (
            list(protected_paths)
            if protected_paths is not None
            else [
                ".github/workflows/**",
                "scripts/ci/config/release-owners.json",
                "scripts/ci/config/main-required-contexts.json",
                ".ai/owners/**",
            ]
        ),
        "merge_strategy": {
            "mode": "single_pr_squash",
            "target_branch_pattern": "^main$",
            "max_diff_bytes": 65536,
            "max_commits_per_batch": 1,
            "require_linked_issue": True,
        },
        "review_gate": {
            "provider": provider,
            "owners_config_path": owners_config_path,
            "owners_config_source": "target_origin_main",
            "eval_provider": "gemini_only",
            "require_review_evidence": True,
            "clean_review_rounds": 0 if provider == "owner_gate_and_review_evidence" else 1,
            "reviews_per_round": 0 if provider == "owner_gate_and_review_evidence" else 1,
            "gemini_hmac_key_path": None,
            "baseline_mode": "repo_baseline",
            "baseline_digest_path": str(td / "baseline_digest.json"),
            "baseline_max_age_seconds": 3600,
            "non_blocking_baseline_noise": [],
            "trusted_logins": ["oahcom", "aimba-release-train"],
            "allow_chatgpt_fallback": False,
        },
        "required_ci": {
            "source": "inline_checks",
            "file_path": None,
            "checks": [{"context": "pytest", "app_id": 15368}],
        },
        "branch_protection": {
            "lock_main": True,
            "watchdog_enabled": False,
            "strict_status_checks": True,
            "enforce_admins": False,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "required_linear_history": True,
            "required_conversation_resolution": False,
            "reconcile_daily_release_branches": False,
        },
        "post_merge_deploy": {
            "deploy_service": deploy_service,
            "circuit_breaker_path": str(state_root / "cb.json") if deploy_service else None,
            "deploy_unit_globs": ["deploy/*.service"],
            "lockfile_globs": ["uv.lock"],
        },
        "state_isolation": {
            "lock_file": str(state_root / "train.lock"),
            "status_file": str(state_root / "status.json"),
            "attempt_state_file": str(state_root / "attempts.json"),
            "integrated_conflict_state_file": str(state_root / "conflicts.json"),
            "git_mirror_path": str(state_root / "mirror.git"),
            "sync_repo_dir": str(state_root / "sync-repo"),
            "pending_cleanup_dir": str(state_root / "pending-cleanup"),
        },
        "hotfix_priority": {
            "enabled": False,
            "label": "priority:p0-hotfix",
            "trusted_only": True,
        },
    }
    (pdir / f"{slug}.json").write_text(json.dumps(payload), encoding="utf-8")
    return pdir


def _make_single_pr_gh(
    *,
    files: list[dict[str, object]],
    comments: list[dict[str, object]],
    pr_created_at: str = CREATED_AT,
    merge_sha: str = MERGE_SHA,
):
    state = {"merges": [], "locks": []}

    class _GH:
        def __init__(self, repo: str, dry_run: bool = False) -> None:
            self.repo = repo
            self.dry_run = dry_run

        def reconcile_main_protection(self, _checks: object, **kw: object) -> None:
            state["locks"].append(kw.get("locked"))

        def get_check_runs(self, _sha: str) -> list[dict[str, object]]:
            return [{
                "id": 1,
                "name": "pytest",
                "status": "completed",
                "conclusion": "success",
                "app": {"id": 15368},
                "created_at": CREATED_AT,
            }]

        def _run(self, args: list[str], *, input_text: str | None = None, **_kw: object) -> str:
            joined = " ".join(args)
            if "rate_limit" in joined:
                return '{"resources":{"core":{"remaining":5000,"reset":0},"graphql":{"remaining":5000,"reset":0}}}'
            if "-X PUT" in joined and "/merge" in joined:
                state["merges"].append(json.loads(input_text or "{}"))
                return json.dumps({"merged": True, "sha": merge_sha})
            raise AssertionError(joined)

        def _run_with_transient_retry(self, args: list[str], **_kw: object) -> str:
            joined = " ".join(args)
            if "pulls?state=open" in joined:
                return json.dumps([[{
                    "number": 55,
                    "draft": False,
                    "created_at": pr_created_at,
                    "mergeable": True,
                    "mergeable_state": "clean",
                    "base": {"ref": "main"},
                    "head": {"sha": HEAD_SHA},
                    "labels": [],
                }]])
            if "/issues/55/comments" in joined:
                return json.dumps([comments])
            if "/files?" in joined:
                return json.dumps([files])
            if "v3.diff" in joined:
                return "+1\n"
            raise AssertionError(joined)

    return _GH, state


class TestEvalConcurrencyPool(unittest.TestCase):
    def test_config_bounds_and_invalid_values(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eval_slots.sqlite3"
            cfg = pool.resolve_eval_pool_config({
                pool.EVAL_SLOTS_DB_PATH_ENV: str(db),
                pool.GLOBAL_EVAL_MAX_CONCURRENCY_ENV: "4",
                pool.EVAL_SLOT_WAIT_TIMEOUT_ENV: "60",
                pool.EVAL_SLOT_LEASE_ENV: "120",
                pool.EVAL_SLOT_POLL_ENV: "0.25",
            })
            self.assertEqual((cfg.max_concurrency, cfg.wait_timeout_seconds, cfg.lease_seconds, cfg.poll_seconds), (4, 60, 120, 0.25))
            for key, bad in (
                (pool.GLOBAL_EVAL_MAX_CONCURRENCY_ENV, "0"),
                (pool.GLOBAL_EVAL_MAX_CONCURRENCY_ENV, "9"),
                (pool.GLOBAL_EVAL_MAX_CONCURRENCY_ENV, "abc"),
                (pool.EVAL_SLOT_WAIT_TIMEOUT_ENV, "5"),
                (pool.EVAL_SLOT_WAIT_TIMEOUT_ENV, "1801"),
                (pool.EVAL_SLOT_LEASE_ENV, "29"),
                (pool.EVAL_SLOT_LEASE_ENV, "3601"),
                (pool.EVAL_SLOT_POLL_ENV, "0.01"),
                (pool.EVAL_SLOT_POLL_ENV, "10.5"),
                (pool.EVAL_SLOT_POLL_ENV, "nan"),
                (pool.EVAL_SLOTS_DB_PATH_ENV, "relative.sqlite3"),
            ):
                with self.assertRaises(pool.EvalSlotConfigError, msg=f"{key}={bad}"):
                    pool.resolve_eval_pool_config({pool.EVAL_SLOTS_DB_PATH_ENV: str(db), key: bad})

    def test_expired_lease_reclaim_token_guard_and_dynamic_shrink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eval_slots.sqlite3"
            now = [1000.0]
            cfg = pool.EvalPoolConfig(db, max_concurrency=2, wait_timeout_seconds=10, lease_seconds=30, poll_seconds=0.05)

            lease1 = pool.try_acquire_eval_slot(REPO, owner_label="r1", config=cfg, clock_fn=lambda: now[0])
            lease2 = pool.try_acquire_eval_slot(OTHER_REPO, owner_label="r2", config=cfg, clock_fn=lambda: now[0])
            self.assertIsNotNone(lease1)
            self.assertIsNotNone(lease2)
            assert lease1 is not None and lease2 is not None
            self.assertIsNone(pool.try_acquire_eval_slot("oahcom/repo3", config=cfg, clock_fn=lambda: now[0]))

            # Wrong token cannot release active slot; valid renew extends expiry.
            fake_lease = pool.EvalSlotLease(db, lease1.slot_id, "wrong-token", REPO, os.getpid(), "fake", 1000.0, 1030.0)
            self.assertFalse(pool.release_eval_slot(fake_lease))
            self.assertTrue(pool.renew_eval_slot(lease1, lease_seconds=60, clock_fn=lambda: now[0]))

            # Simulate SIGKILL on lease2: advance time past lease2 expiry (1030), before lease1 expiry (1060).
            now[0] = 1035.0
            # Dynamic shrink to 1 blocks new acquisition while lease1 (renewed to 1060) is still active.
            shrunk = pool.EvalPoolConfig(db, max_concurrency=1, wait_timeout_seconds=10, lease_seconds=30, poll_seconds=0.05)
            self.assertIsNone(pool.try_acquire_eval_slot("oahcom/repo3", config=shrunk, clock_fn=lambda: now[0]))
            # Full pool (max=2) reclaims expired lease2 and grants slot 2.
            lease3 = pool.try_acquire_eval_slot("oahcom/repo3", config=cfg, clock_fn=lambda: now[0])
            self.assertIsNotNone(lease3)
            assert lease3 is not None
            self.assertEqual(lease3.slot_id, lease2.slot_id)
            self.assertFalse(pool.release_eval_slot(lease2))
            self.assertTrue(pool.release_eval_slot(lease3))
            self.assertTrue(pool.release_eval_slot(lease1))

    def test_fifo_multithread_contention_and_cancel_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eval_slots.sqlite3"
            cfg = pool.EvalPoolConfig(db, max_concurrency=1, wait_timeout_seconds=10, lease_seconds=30, poll_seconds=0.05)
            holder_ready = threading.Event()
            release_holder = threading.Event()
            acquired_order: list[str] = []
            order_lock = threading.Lock()

            def _holder() -> None:
                with pool.acquire_eval_slot("oahcom/holder", config=cfg):
                    holder_ready.set()
                    release_holder.wait(timeout=5.0)

            def _waiter(name: str) -> None:
                with pool.acquire_eval_slot(name, config=cfg):
                    with order_lock:
                        acquired_order.append(name)

            t_hold = threading.Thread(target=_holder)
            t_hold.start()
            self.assertTrue(holder_ready.wait(timeout=3.0))

            t1 = threading.Thread(target=_waiter, args=("oahcom/waiter-1",))
            t1.start()
            # Wait until waiter-1 is enqueued in SQLite so FIFO order is deterministic.
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                con = sqlite3.connect(str(db))
                cnt = con.execute("SELECT COUNT(*) FROM eval_slot_waiters WHERE repo='oahcom/waiter-1'").fetchone()[0]
                con.close()
                if cnt == 1:
                    break
                time.sleep(0.02)
            t2 = threading.Thread(target=_waiter, args=("oahcom/waiter-2",))
            t2.start()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                con = sqlite3.connect(str(db))
                cnt = con.execute("SELECT COUNT(*) FROM eval_slot_waiters WHERE repo='oahcom/waiter-2'").fetchone()[0]
                con.close()
                if cnt == 1:
                    break
                time.sleep(0.02)

            # Cancelled waiter removes its own waiter row immediately.
            with self.assertRaises(pool.EvalSlotCancelledError):
                with pool.acquire_eval_slot("oahcom/cancelled", config=cfg, stop_requested_fn=lambda: True):
                    pass

            release_holder.set()
            for t in (t_hold, t1, t2):
                t.join(timeout=5.0)
                self.assertFalse(t.is_alive())
            self.assertEqual(acquired_order, ["oahcom/waiter-1", "oahcom/waiter-2"])
            self.assertEqual(pool.list_active_eval_slots(db), [])
            con = sqlite3.connect(str(db))
            rem_waiters = con.execute("SELECT COUNT(*) FROM eval_slot_waiters").fetchone()[0]
            con.close()
            self.assertEqual(rem_waiters, 0)

    def test_symlink_db_path_rejected(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink creation not guaranteed on Windows")
        with tempfile.TemporaryDirectory() as td:
            real_db = Path(td) / "real.sqlite3"
            real_db.touch()
            link_db = Path(td) / "link.sqlite3"
            os.symlink(real_db, link_db)
            cfg = pool.EvalPoolConfig(link_db, max_concurrency=1, wait_timeout_seconds=10, lease_seconds=30, poll_seconds=0.05)
            with self.assertRaises(pool.EvalSlotConfigError):
                pool.try_acquire_eval_slot(REPO, config=cfg)


class TestSinglePROwnerGateAndGuards(unittest.TestCase):
    def test_profile_requires_owners_config_path_for_owner_gate_provider(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = _write_v2_single_pr_profile(Path(td), owners_config_path=None)
            with self.assertRaises(rp.RepoProfileError) as ctx:
                rp.get_repo_profile(REPO, pdir)
            self.assertIn("owners_config_path", str(ctx.exception))

    def test_governance_path_guard_rename_truncation_and_traversal(self) -> None:
        pats = (".github/workflows/**", "scripts/ci/config/release-owners.json")
        ok, reason = spog.check_pr_governance_paths_blocked(
            protected_patterns=pats,
            file_entries=[{"filename": "src/main.py", "status": "modified"}],
        )
        self.assertTrue(ok, reason)

        # Rename out of protected path must still block.
        ok, reason = spog.check_pr_governance_paths_blocked(
            protected_patterns=pats,
            file_entries=[{
                "filename": "docs/moved.yml",
                "previous_filename": ".github/workflows/ci.yml",
                "status": "renamed",
            }],
        )
        self.assertFalse(ok)
        self.assertIn("blocked_protected_governance_path:.github/workflows/ci.yml", reason)

        # Missing previous_filename on rename fails closed.
        ok, reason = spog.check_pr_governance_paths_blocked(
            protected_patterns=pats,
            file_entries=[{"filename": "docs/moved.yml", "status": "renamed"}],
        )
        self.assertFalse(ok)
        self.assertIn("pr_files_missing_previous_filename", reason)

        # API truncation >= 3000 fails closed.
        big = [{"filename": f"src/f{i}.py", "status": "modified"} for i in range(3000)]
        ok, reason = spog.check_pr_governance_paths_blocked(protected_patterns=pats, file_entries=big)
        self.assertFalse(ok)
        self.assertIn("pr_files_api_truncated", reason)

        # Absolute path / traversal caught via match_protected_governance_paths.
        ok, reason = spog.check_pr_governance_paths_blocked(
            protected_patterns=pats,
            file_entries=[{"filename": "/etc/passwd", "status": "added"}],
        )
        self.assertFalse(ok)
        self.assertIn("<path-traversal>", reason)

    def test_single_pr_v2_owner_gate_ed25519_pre_review_and_deploy_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            priv, pub_pem = _make_ed25519_keypair(td)
            session_db = td / "sessions.sqlite3"
            sqlite3.connect(str(session_db)).close()
            pdir = _write_v2_single_pr_profile(td)

            # 1. pre_review_only & auto_squash_merge=False fail closed at schema AND runtime entry.
            pdir_pre = _write_v2_single_pr_profile(td / "pre", pre_review_only=True)
            with self.assertRaises(rp.RepoProfileError):
                rp.get_repo_profile(REPO, pdir_pre)

            import dataclasses
            loaded = rp.get_repo_profile(REPO, pdir)
            tampered_pre = dataclasses.replace(
                loaded, v2_ext=dataclasses.replace(loaded.v2_ext, pre_review_only=True)
            )
            with mock.patch.object(sp, "get_repo_profile", return_value=tampered_pre):
                with self.assertRaises(RuntimeError) as ctx1:
                    sp.run_single_pr_squash(REPO, profiles_dir=pdir, session_db=str(session_db))
            self.assertIn("pre_review_only_auto_merge_forbidden", str(ctx1.exception))

            pdir_dis = _write_v2_single_pr_profile(td / "dis", auto_squash_merge=False)
            with self.assertRaises(RuntimeError) as ctx2:
                sp.run_single_pr_squash(REPO, profiles_dir=pdir_dis, session_db=str(session_db))
            self.assertIn("auto_squash_merge_disabled_by_profile", str(ctx2.exception))

            # 2. Signed receipt passes; tampered signature rejected.
            good_sig = sig_mod.sign_owner_gate_receipt(
                repo=REPO, pr_number=55, run=1, head_sha=HEAD_SHA, status="passed", private_key_path=priv,
            )
            good_comments = [{
                "user": {"login": "oahcom"},
                "body": format_owner_gate_receipt(1, HEAD_SHA, "passed", signature=good_sig),
                "created_at": CREATED_AT,
            }]
            bad_sig = ("0" if good_sig[0] != "0" else "1") + good_sig[1:]
            bad_comments = [{
                "user": {"login": "oahcom"},
                "body": format_owner_gate_receipt(1, HEAD_SHA, "passed", signature=bad_sig),
                "created_at": CREATED_AT,
            }]
            gh_bad, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=bad_comments)
            res_bad = sp.run_single_pr_squash(
                REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db),
                github_cli_cls=gh_bad,
                verify_evidence_fn=lambda *_a, **_kw: (True, "ok"),
                receipt_public_key_pem=pub_pem,
            )
            self.assertEqual(res_bad["status"], "no_eligible_prs")
            self.assertEqual(res_bad["skipped_prs"][0]["reason"], "owner_gate_receipt_signature_invalid")

            # 3. Protected governance path blocked even with valid Ed25519 receipt.
            gh_gov, _ = _make_single_pr_gh(
                files=[{"filename": ".github/workflows/evil.yml", "status": "modified"}],
                comments=good_comments,
            )
            res_gov = sp.run_single_pr_squash(
                REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db),
                github_cli_cls=gh_gov,
                verify_evidence_fn=lambda *_a, **_kw: (True, "ok"),
                receipt_public_key_pem=pub_pem,
            )
            self.assertEqual(res_gov["status"], "no_eligible_prs")
            self.assertIn("blocked_protected_governance_path", res_gov["skipped_prs"][0]["reason"])

            # 4. Budget < 360s before unlock/merge defers without unlocking or merging.
            gh_ok, st_ok = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=good_comments)
            res_def = sp.run_single_pr_squash(
                REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db),
                github_cli_cls=gh_ok,
                verify_evidence_fn=lambda *_a, **_kw: (True, "ok"),
                receipt_public_key_pem=pub_pem,
                cycle_deadline=350.0,
                clock_fn=lambda: 0.0,
            )
            self.assertEqual(res_def["status"], "deferred_deploy_budget")
            self.assertFalse(res_def["promoted"])
            self.assertEqual(st_ok["merges"], [])
            self.assertEqual(st_ok["locks"], [])

            # 5. Budget drops below 360s during merge/relock: skips svc-deploy and reports deployed=False.
            ticks = iter([0.0, 100.0])  # pre-merge remaining=400s (>=360s); pre-deploy remaining=300s (<360s).
            dep_calls: list[list[str]] = []
            gh_mid, st_mid = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=good_comments)
            res_mid = sp.run_single_pr_squash(
                REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db),
                github_cli_cls=gh_mid,
                verify_evidence_fn=lambda *_a, **_kw: (True, "ok"),
                receipt_public_key_pem=pub_pem,
                deploy_runner_fn=lambda cmd: (dep_calls.append(cmd), subprocess.CompletedProcess(cmd, 0))[1],
                cycle_deadline=400.0,
                clock_fn=lambda: next(ticks),
            )
            self.assertEqual(res_mid["status"], "merged_deploy_deferred")
            self.assertTrue(res_mid["promoted"])
            self.assertFalse(res_mid["deployed"])
            self.assertIn("insufficient_deploy_budget", res_mid["deploy_deferred_reason"])
            self.assertEqual(len(st_mid["merges"]), 1)
            self.assertEqual(dep_calls, [])

    def test_deploy_budget_env_bounds(self) -> None:
        self.assertEqual(spog.resolve_min_deploy_budget_seconds({}), 360.0)
        for bad in ("300.0", "299.0", "1201.0", "nan", "bad"):
            with self.assertRaises(ValueError, msg=bad):
                spog.resolve_min_deploy_budget_seconds({spog.MIN_DEPLOY_BUDGET_ENV: bad})

    def test_auto_merge_blocks_protected_governance_path(self) -> None:
        pr = {
            "number": 77,
            "title": "chore: edit workflow",
            "body": "body",
            "state": "OPEN",
            "createdAt": CREATED_AT,
            "baseRefName": "release/2026-12-27",
            "baseRefOid": BASE_SHA,
            "headRefName": "feat/wf",
            "headRefOid": HEAD_SHA,
            "isDraft": False,
            "isCrossRepository": False,
            "author": {"login": "oahcom"},
            "labels": [{"name": "ready-for-release"}],
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
        }
        comments = [{
            "user": {"login": "oahcom"},
            "body": format_owner_gate_receipt(1, HEAD_SHA, "passed"),
            "createdAt": CREATED_AT,
        }]
        merges: list[object] = []
        with mock.patch.object(auto_merge, "verify_review_evidence", return_value=(True, "ok")):
            res = auto_merge.maybe_auto_squash_merge(
                "oahcom/AiMemoryBrainArchitecture",
                pr,
                comments=comments,
                active_release_branch="release/2026-12-27",
                trusted_logins=frozenset({"oahcom"}),
                required_checks=("pytest",),
                session_verifier=lambda _m, _s: (True, "ok"),
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _s: [{
                    "id": 1, "name": "pytest", "status": "completed", "conclusion": "success",
                    "app": {"id": 15368}, "created_at": CREATED_AT,
                }],
                get_pr_files_fn=lambda _r, _n: [{"filename": ".github/workflows/ci.yml", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: (merges.append(cmd), subprocess.CompletedProcess(cmd, 0))[1],
            )
        self.assertEqual(res.status, "refused")
        self.assertFalse(res.merged)
        self.assertIn("blocked_protected_governance_path", res.reason)
        self.assertEqual(merges, [])

    def test_auto_merge_governance_guard_real_git_repo_rename(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            repo = Path(td_raw) / "repo"
            repo.mkdir()
            def _git(*args: str) -> str:
                p = subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True, check=True)
                return p.stdout.strip()
            _git("init", "-b", "main")
            _git("config", "user.email", "test@example.com")
            _git("config", "user.name", "Tester")
            wf = repo / ".github" / "workflows" / "ci.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text("name: ci\n", encoding="utf-8")
            (repo / "app.py").write_text("print(1)\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "init")
            base_sha = _git("rev-parse", "HEAD")

            # Clean branch passes.
            _git("checkout", "-b", "feat/clean", base_sha)
            (repo / "app.py").write_text("print(2)\n", encoding="utf-8")
            _git("add", "app.py")
            _git("commit", "-m", "clean")
            clean_sha = _git("rev-parse", "HEAD")
            ok_clean, reason_clean = spog.check_auto_merge_governance_paths(
                "oahcom/AiMemoryBrainArchitecture", 1, base_sha, clean_sha, repo_root=repo,
            )
            self.assertTrue(ok_clean, reason_clean)

            # Branch renaming protected workflow out to docs/ is blocked via real git merge-base diff.
            _git("checkout", "-b", "feat/rename-wf", base_sha)
            target = repo / "docs" / "ci-copy.yml"
            target.parent.mkdir(parents=True)
            _git("mv", ".github/workflows/ci.yml", "docs/ci-copy.yml")
            _git("commit", "-m", "move wf")
            rename_sha = _git("rev-parse", "HEAD")
            ok_ren, reason_ren = spog.check_auto_merge_governance_paths(
                "oahcom/AiMemoryBrainArchitecture", 2, base_sha, rename_sha, repo_root=repo,
            )
            self.assertFalse(ok_ren)
            self.assertIn("blocked_protected_governance_path:.github/workflows/ci.yml", reason_ren)

    def test_repo_baseline_digest_json_validation_and_dispatch_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            digest = td / "baseline_digest.json"
            base_env = {
                "AIMBA_BASELINE_MODE": "repo_baseline",
                "AIMBA_BASELINE_DIGEST_PATH": str(digest),
                "AIMBA_EXPECTED_REPO": REPO,
                "AIMBA_EXPECTED_MAIN_SHA": HEAD_SHA,
                "AIMBA_BASELINE_MAX_AGE_SECONDS": "3600",
            }
            # Missing -> 4
            self.assertEqual(disp._verify_baseline_digest(base_env), 4)
            # Empty -> 4
            digest.write_text("", encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 4)
            # Invalid JSON -> 6
            digest.write_text("{bad", encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 6)
            # Cross-repo swap -> 7
            good_obj = {
                "repo": OTHER_REPO,
                "head_sha": HEAD_SHA,
                "required_contexts": ["pytest"],
                "architecture_red_lines": ["fail-closed"],
            }
            digest.write_text(json.dumps(good_obj), encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 7)
            # Matching repo + wrong SHA -> 7
            good_obj["repo"] = REPO
            good_obj["head_sha"] = BASE_SHA
            digest.write_text(json.dumps(good_obj), encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 7)
            # Valid -> 0
            good_obj["head_sha"] = HEAD_SHA
            digest.write_text(json.dumps(good_obj), encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 0)
            # Stale -> 5
            old = os.path.getmtime(digest) - 7200
            os.utime(digest, (old, old))
            self.assertEqual(disp._verify_baseline_digest(base_env), 5)
            # Missing AIMBA_EXPECTED_REPO in repo_baseline mode -> 6
            env_no_repo = dict(base_env)
            env_no_repo.pop("AIMBA_EXPECTED_REPO")
            self.assertEqual(disp._verify_baseline_digest(env_no_repo), 6)
            # Symlink -> 6
            if os.name != "nt":
                link = td / "link_digest.json"
                os.symlink(digest, link)
                env_link = dict(base_env, AIMBA_BASELINE_DIGEST_PATH=str(link))
                self.assertEqual(disp._verify_baseline_digest(env_link), 6)


if __name__ == "__main__":
    unittest.main()
