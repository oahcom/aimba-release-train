"""PR 1C unit & integration tests: v2 single_pr_squash Owner Gate, SHA-bound governance path guard
(Compare + Git Trees modes 120000/160000), durable pending-deploy recovery, auto_merge governance guard,
deploy budget guard, and single-fd repo baseline validation."""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_CI_DIR = _REPO_ROOT / "scripts" / "ci"
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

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
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
    os.chmod(priv, 0o600)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    return priv, pub.read_text(encoding="utf-8")


def _write_v2_single_pr_profile(
    td: Path,
    *,
    repo: str = REPO,
    provider: str = "owner_gate_and_review_evidence",
    owners_config_path: str | None = "scripts/ci/config/release-owners.json",
    pre_review_only: bool = False,
    auto_squash_merge: bool = True,
    require_linked_issue: bool = False,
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
        "governance_flags": {"require_eleven_questions": False, "auto_squash_merge": auto_squash_merge},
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
            "require_linked_issue": require_linked_issue,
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
        "required_ci": {"source": "inline_checks", "file_path": None, "checks": [{"context": "pytest", "app_id": 15368}]},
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
        "hotfix_priority": {"enabled": False, "label": "priority:p0-hotfix", "trusted_only": True},
    }
    (pdir / f"{slug}.json").write_text(json.dumps(payload), encoding="utf-8")
    return pdir


def _make_single_pr_gh(
    *,
    files: list[dict[str, object]],
    comments: list[dict[str, object]],
    tree_truncated: bool = False,
    merge_base_sha: str | None = BASE_SHA,
    base_tree: list[dict[str, object]] | None = None,
    head_tree: list[dict[str, object]] | None = None,
    pr_created_at: str = CREATED_AT,
    merge_sha: str = MERGE_SHA,
):
    state: dict[str, list[object]] = {"merges": [], "locks": []}

    class _GH:
        def __init__(self, repo: str, dry_run: bool = False) -> None:
            self.repo = repo
            self.dry_run = dry_run

        def reconcile_main_protection(self, _checks: object, **kw: object) -> None:
            state["locks"].append(kw.get("locked"))

        def get_check_runs(self, _sha: str) -> list[dict[str, object]]:
            return [{"id": 1, "name": "pytest", "status": "completed", "conclusion": "success", "app": {"id": 15368}, "created_at": CREATED_AT}]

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
                    "number": 55, "draft": False, "created_at": pr_created_at,
                    "mergeable": True, "mergeable_state": "clean",
                    "base": {"ref": "main", "sha": BASE_SHA}, "head": {"sha": HEAD_SHA}, "labels": [],
                }]])
            if "/issues/55/comments" in joined:
                return json.dumps([comments])
            if "/compare/" in joined:
                pl: dict[str, object] = {"files": files}
                if merge_base_sha is not None:
                    pl["merge_base_commit"] = {"sha": merge_base_sha}
                return json.dumps(pl)
            if f"/git/trees/{HEAD_SHA}" in joined:
                entries = head_tree if head_tree is not None else [{"path": str(f["filename"]), "mode": str(f.get("mode", "100644"))} for f in files if "filename" in f]
                return json.dumps({"truncated": tree_truncated, "tree": entries})
            if "/git/trees/" in joined:
                t_sha = joined.split("/git/trees/")[1].split("?")[0].lower()
                if merge_base_sha is not None and t_sha == merge_base_sha.lower():
                    entries = base_tree if base_tree is not None else [{"path": str(f["filename"]), "mode": str(f.get("mode", "100644"))} for f in files if "filename" in f]
                    return json.dumps({"truncated": False, "tree": entries})
                raise AssertionError(f"unexpected tree sha {t_sha} (expected merge_base={merge_base_sha})")
            if "v3.diff" in joined:
                return "+1\n"
            raise AssertionError(joined)

    return _GH, state


class TestSinglePROwnerGateAndGuards(unittest.TestCase):
    def test_profile_validation_owner_gate_and_v2_require_linked_issue_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdir = _write_v2_single_pr_profile(Path(td), owners_config_path=None)
            with self.assertRaises(rp.RepoProfileError) as ctx:
                rp.get_repo_profile(REPO, pdir)
            self.assertIn("owners_config_path", str(ctx.exception))

            pdir2 = _write_v2_single_pr_profile(Path(td) / "li", require_linked_issue=True)
            with self.assertRaises(rp.RepoProfileError) as ctx2:
                rp.get_repo_profile(REPO, pdir2)
            self.assertIn("require_linked_issue", str(ctx2.exception))

    def test_governance_path_guard_rename_truncation_symlink_and_gitlink(self) -> None:
        pats = (".github/workflows/**", "scripts/ci/config/release-owners.json")
        ok, reason = spog.check_pr_governance_paths_blocked(protected_patterns=pats, file_entries=[{"filename": "src/main.py", "status": "modified"}])
        self.assertTrue(ok, reason)

        ok, reason = spog.check_pr_governance_paths_blocked(
            protected_patterns=pats,
            file_entries=[{"filename": "docs/moved.yml", "previous_filename": ".github/workflows/ci.yml", "status": "renamed"}],
        )
        self.assertFalse(ok)
        self.assertIn("blocked_protected_governance_path:.github/workflows/ci.yml", reason)

        ok, reason = spog.check_pr_governance_paths_blocked(protected_patterns=pats, file_entries=[{"filename": "docs/moved.yml", "status": "renamed"}])
        self.assertFalse(ok)
        self.assertIn("pr_files_missing_previous_filename", reason)

        # SHA-bound Compare + Git Trees blocks 120000 symlink, 160000 ancestor gitlink, truncated trees, and >=300 compare cap.
        gh_sym, _ = _make_single_pr_gh(files=[{"filename": "safe/link", "status": "added"}], head_tree=[{"path": "safe/link", "mode": "120000"}], comments=[])
        ok, reason, _ = spog.fetch_and_check_sha_bound_api_governance(gh_sym(REPO)._run_with_transient_retry, REPO, BASE_SHA, HEAD_SHA, protected_patterns=pats)
        self.assertFalse(ok)
        self.assertIn("<symlink-escape>", reason)

        gh_gl, _ = _make_single_pr_gh(files=[{"filename": ".github", "status": "added"}], head_tree=[{"path": ".github", "mode": "160000"}], comments=[])
        ok, reason, _ = spog.fetch_and_check_sha_bound_api_governance(gh_gl(REPO)._run_with_transient_retry, REPO, BASE_SHA, HEAD_SHA, protected_patterns=pats)
        self.assertFalse(ok)
        self.assertIn("blocked_protected_governance_path:.github", reason)

        gh_trunc, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], tree_truncated=True, comments=[])
        ok, reason, _ = spog.fetch_and_check_sha_bound_api_governance(gh_trunc(REPO)._run_with_transient_retry, REPO, BASE_SHA, HEAD_SHA, protected_patterns=pats)
        self.assertFalse(ok)
        self.assertIn("git_tree_truncated", reason)

        gh_cap, _ = _make_single_pr_gh(files=[{"filename": f"src/f{i}.py", "status": "modified"} for i in range(300)], comments=[])
        ok, reason, _ = spog.fetch_and_check_sha_bound_api_governance(gh_cap(REPO)._run_with_transient_retry, REPO, BASE_SHA, HEAD_SHA, protected_patterns=pats)
        self.assertFalse(ok)
        self.assertIn("compare_files_truncated", reason)

        # Missing merge_base_commit fails closed.
        gh_nomb, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], merge_base_sha=None, comments=[])
        ok, reason, _ = spog.fetch_and_check_sha_bound_api_governance(gh_nomb(REPO)._run_with_transient_retry, REPO, BASE_SHA, HEAD_SHA, protected_patterns=pats)
        self.assertFalse(ok)
        self.assertIn("compare_missing_merge_base_commit", reason)

        # Drifted base_sha queries merge_base_commit tree (not base_sha), and status='modified' replacing 120000->100644 is blocked.
        mb_sha = "d" * 40
        gh_mod_sym, _ = _make_single_pr_gh(
            files=[{"filename": "safe/link", "status": "modified"}],
            merge_base_sha=mb_sha,
            base_tree=[{"path": "safe/link", "mode": "120000"}],
            head_tree=[{"path": "safe/link", "mode": "100644"}],
            comments=[],
        )
        ok, reason, _ = spog.fetch_and_check_sha_bound_api_governance(gh_mod_sym(REPO)._run_with_transient_retry, REPO, BASE_SHA, HEAD_SHA, protected_patterns=pats)
        self.assertFalse(ok)
        self.assertIn("<symlink-escape>", reason)

        # Missing path in head_modes fails closed (no silent fallback to 100644).
        gh_miss, _ = _make_single_pr_gh(
            files=[{"filename": "src/ghost.py", "status": "added"}],
            head_tree=[{"path": "src/other.py", "mode": "100644"}],
            comments=[],
        )
        ok, reason, _ = spog.fetch_and_check_sha_bound_api_governance(gh_miss(REPO)._run_with_transient_retry, REPO, BASE_SHA, HEAD_SHA, protected_patterns=pats)
        self.assertFalse(ok)
        self.assertIn("git_tree_missing_path:head:src/ghost.py", reason)

    def test_single_pr_v2_owner_gate_pending_deploy_recovery_and_health_contract(self) -> None:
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
            loaded = rp.get_repo_profile(REPO, pdir)
            tampered_pre = dataclasses.replace(loaded, v2_ext=dataclasses.replace(loaded.v2_ext, pre_review_only=True))
            with mock.patch.object(sp, "get_repo_profile", return_value=tampered_pre):
                with self.assertRaises(RuntimeError) as ctx1:
                    sp.run_single_pr_squash(REPO, profiles_dir=pdir, session_db=str(session_db))
            self.assertIn("pre_review_only_auto_merge_forbidden", str(ctx1.exception))
            pdir_dis = _write_v2_single_pr_profile(td / "dis", auto_squash_merge=False)
            with self.assertRaises(RuntimeError) as ctx2:
                sp.run_single_pr_squash(REPO, profiles_dir=pdir_dis, session_db=str(session_db))
            self.assertIn("auto_squash_merge_disabled_by_profile", str(ctx2.exception))

            # 2. Signed receipt vs tampered signature vs symlink governance block.
            good_sig = sig_mod.sign_owner_gate_receipt(repo=REPO, pr_number=55, run=1, head_sha=HEAD_SHA, status="passed", private_key_path=priv)
            good_comments = [{"user": {"login": "oahcom"}, "body": format_owner_gate_receipt(1, HEAD_SHA, "passed", signature=good_sig), "created_at": CREATED_AT}]
            bad_sig = ("0" if good_sig[0] != "0" else "1") + good_sig[1:]
            gh_bad, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=[{"user": {"login": "oahcom"}, "body": format_owner_gate_receipt(1, HEAD_SHA, "passed", signature=bad_sig), "created_at": CREATED_AT}])
            res_bad = sp.run_single_pr_squash(REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_bad, verify_evidence_fn=lambda *_a, **_kw: (True, "ok"), receipt_public_key_pem=pub_pem)
            self.assertEqual(res_bad["skipped_prs"][0]["reason"], "owner_gate_receipt_signature_invalid")

            gh_sym, _ = _make_single_pr_gh(files=[{"filename": "safe/link", "status": "added"}], head_tree=[{"path": "safe/link", "mode": "120000"}], comments=good_comments)
            res_sym = sp.run_single_pr_squash(REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_sym, verify_evidence_fn=lambda *_a, **_kw: (True, "ok"), receipt_public_key_pem=pub_pem)
            self.assertIn("<symlink-escape>", res_sym["skipped_prs"][0]["reason"])

            # 3. Budget < 360s before unlock/merge defers without merging.
            gh_ok, st_ok = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=good_comments)
            res_def = sp.run_single_pr_squash(REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_ok, verify_evidence_fn=lambda *_a, **_kw: (True, "ok"), receipt_public_key_pem=pub_pem, cycle_deadline=350.0, clock_fn=lambda: 0.0)
            self.assertEqual(res_def["status"], "deferred_deploy_budget")
            self.assertEqual(st_ok["merges"], [])

            # 4. Budget drops mid-merge: persists pending-deploy marker, emits deploy_deferred (NOT cycle_ok!), then next cycle recovers deploy!
            ticks = iter([0.0, 100.0])
            dep_calls: list[list[str]] = []
            buf = io.StringIO()
            gh_mid, st_mid = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=good_comments)
            with contextlib.redirect_stdout(buf):
                res_mid = sp.run_single_pr_squash(
                    REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_mid,
                    verify_evidence_fn=lambda *_a, **_kw: (True, "ok"), receipt_public_key_pem=pub_pem,
                    deploy_runner_fn=lambda cmd: (dep_calls.append(cmd), subprocess.CompletedProcess(cmd, 0))[1],
                    cycle_deadline=400.0, clock_fn=lambda: next(ticks),
                )
            out_txt = buf.getvalue()
            self.assertEqual(res_mid["status"], "merged_deploy_deferred")
            self.assertFalse(res_mid["deployed"])
            self.assertIn('"state": "deploy_deferred"', out_txt)
            self.assertNotIn('"state": "cycle_ok"', out_txt)
            pd_path = Path(res_mid["pending_deploy_path"])
            self.assertTrue(pd_path.is_file())
            self.assertEqual(dep_calls, [])
            self.assertEqual(len(st_mid["merges"]), 1)

            # Tampered service in pending-deploy marker is rejected Fail-Closed (never passed to svc-deploy).
            gh_empty, _ = _make_single_pr_gh(files=[], comments=[])
            from _release_train_state_io import StateIOError
            bad_rec = json.loads(pd_path.read_text(encoding="utf-8"))
            bad_rec["service"] = "evil-service"
            pd_path.write_text(json.dumps(bad_rec), encoding="utf-8")
            with self.assertRaises(StateIOError):
                sp.run_single_pr_squash(REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_empty, deploy_runner_fn=lambda cmd: dep_calls.append(cmd), cycle_deadline=500.0, clock_fn=lambda: 0.0)
            self.assertEqual(dep_calls, [])

            # Restore valid service, verify cancelled signal_guard blocks recovery, then recover cleanly.
            bad_rec["service"] = "so-mcp"
            pd_path.write_text(json.dumps(bad_rec), encoding="utf-8")
            from release_train_signal_guard import RunCancelledError
            with mock.patch("release_train_single_pr.ShutdownSignalGuard") as mg:
                mg.return_value.__enter__.return_value.is_cancelled.return_value = True
                with self.assertRaises(RunCancelledError):
                    sp.run_single_pr_squash(REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_empty, deploy_runner_fn=lambda cmd: dep_calls.append(cmd), cycle_deadline=500.0, clock_fn=lambda: 0.0)
            self.assertEqual(dep_calls, [])

            # Next cycle with sufficient budget recovers pending deploy BEFORE scanning any PRs, then clears marker.
            res_rec = sp.run_single_pr_squash(
                REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_empty,
                deploy_runner_fn=lambda cmd: (dep_calls.append(cmd), subprocess.CompletedProcess(cmd, 0))[1],
                cycle_deadline=500.0, clock_fn=lambda: 0.0,
            )
            self.assertEqual(res_rec["status"], "recovered_pending_deploy")
            self.assertTrue(res_rec["deployed"])
            self.assertFalse(pd_path.exists())
            self.assertEqual(len(dep_calls), 1)

            # 5. Invalid AIMBA_SINGLE_PR_MIN_DEPLOY_BUDGET_SECONDS with cycle_deadline=None fails BEFORE merge.
            gh_env, st_env = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=good_comments)
            with mock.patch.dict(os.environ, {spog.MIN_DEPLOY_BUDGET_ENV: "300"}):
                with self.assertRaises(ValueError):
                    sp.run_single_pr_squash(REPO, dry_run=False, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_env, verify_evidence_fn=lambda *_a, **_kw: (True, "ok"), receipt_public_key_pem=pub_pem, cycle_deadline=None)
            self.assertEqual(st_env["merges"], [])

    def test_real_sqlite_verify_review_evidence_and_receipt_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            priv, pub_pem = _make_ed25519_keypair(td)
            session_db = td / "work-items.sqlite3"
            w_id = "11111111-1111-4111-8111-111111111111"
            r1_id = "22222222-2222-4222-8222-222222222222"
            r2_id = "33333333-3333-4333-8333-333333333333"
            r1_reply, r2_reply = "Looks clean.\nFINAL VERDICT: APPROVE\n", "Verified.\nFINAL VERDICT: APPROVE\n"
            r1_prompt, r2_prompt = f"Review {REPO} PR #55 commit {HEAD_SHA}", f"Audit {REPO} PR #55 commit {HEAD_SHA}"
            r1_f, r2_f = td / "r1.txt", td / "r2.txt"
            r1_f.write_bytes(r1_reply.encode("utf-8"))
            r2_f.write_bytes(r2_reply.encode("utf-8"))
            r1_hash, r2_hash = hashlib.sha256(r1_reply.encode("utf-8")).hexdigest(), hashlib.sha256(r2_reply.encode("utf-8")).hexdigest()
            p1_hash, p2_hash = hashlib.sha256(r1_prompt.encode("utf-8")).hexdigest(), hashlib.sha256(r2_prompt.encode("utf-8")).hexdigest()
            con = sqlite3.connect(str(session_db))
            con.execute("CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)")
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_id,))
            for sid, ptxt, rhash, ap in ((r1_id, r1_prompt, r1_hash, str(r1_f)), (r2_id, r2_prompt, r2_hash, str(r2_f))):
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (sid,))
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (sid, json.dumps({"prompt": ptxt}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": rhash, "archive_path": ap})))
            con.commit()
            con.close()
            ev_json = json.dumps({
                "schema_version": 2, "head_sha": HEAD_SHA, "worker_session": w_id,
                "reviewer_1": r1_id, "reviewer_2": r2_id,
                "reviewer_1_prompt_sha256": p1_hash, "reviewer_2_prompt_sha256": p2_hash,
                "reviewer_1_reply": r1_reply, "reviewer_2_reply": r2_reply,
                "reviewer_1_reply_sha256": r1_hash, "reviewer_2_reply_sha256": r2_hash, "verdict": "APPROVE_2X",
            })
            ev_comment = {"user": {"login": "oahcom"}, "body": f"<!-- AIMBA_REVIEW_EVIDENCE: {ev_json} -->", "created_at": CREATED_AT}
            pdir = _write_v2_single_pr_profile(td)
            bypass_sig = sig_mod.sign_owner_gate_receipt(repo=REPO, pr_number=55, run=2, head_sha=HEAD_SHA, status="auto_bypassed", private_key_path=priv)
            gh_ok, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=[ev_comment, {"user": {"login": "oahcom"}, "body": format_owner_gate_receipt(2, HEAD_SHA, "auto_bypassed", signature=bypass_sig), "created_at": CREATED_AT}])
            with mock.patch.dict(os.environ, {sig_mod.SIGNING_PUBKEY_ENV: pub_pem}):
                self.assertEqual(sp.run_single_pr_squash(REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_ok)["status"], "dry_run_selected")

            bad_b = sig_mod.sign_owner_gate_receipt(repo=REPO, pr_number=55, run=1, head_sha=HEAD_SHA, status="auto_bypassed", private_key_path=priv)
            gh_r1, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=[ev_comment, {"user": {"login": "oahcom"}, "body": format_owner_gate_receipt(1, HEAD_SHA, "auto_bypassed", signature=bad_b), "created_at": CREATED_AT}])
            with mock.patch.dict(os.environ, {sig_mod.SIGNING_PUBKEY_ENV: pub_pem}):
                self.assertIn("owner_gate_receipt_invalid_status", sp.run_single_pr_squash(REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_r1)["skipped_prs"][0]["reason"])

            pass_sig = sig_mod.sign_owner_gate_receipt(repo=REPO, pr_number=55, run=1, head_sha=HEAD_SHA, status="passed", private_key_path=priv)
            gh_forge, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=[ev_comment, {"user": {"login": "attacker"}, "body": format_owner_gate_receipt(1, HEAD_SHA, "passed", signature=pass_sig), "created_at": CREATED_AT}])
            with mock.patch.dict(os.environ, {sig_mod.SIGNING_PUBKEY_ENV: pub_pem}):
                self.assertEqual(sp.run_single_pr_squash(REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_forge)["skipped_prs"][0]["reason"], "owner_gate_receipt_missing")

            stale_sig = sig_mod.sign_owner_gate_receipt(repo=REPO, pr_number=55, run=1, head_sha=BASE_SHA, status="passed", private_key_path=priv)
            gh_stale, _ = _make_single_pr_gh(files=[{"filename": "src/a.py", "status": "modified"}], comments=[ev_comment, {"user": {"login": "oahcom"}, "body": format_owner_gate_receipt(1, BASE_SHA, "passed", signature=stale_sig), "created_at": CREATED_AT}])
            with mock.patch.dict(os.environ, {sig_mod.SIGNING_PUBKEY_ENV: pub_pem}):
                self.assertIn("owner_gate_receipt_head_mismatch", sp.run_single_pr_squash(REPO, dry_run=True, profiles_dir=pdir, session_db=str(session_db), github_cli_cls=gh_stale)["skipped_prs"][0]["reason"])

    def test_auto_merge_governance_guard_real_git_repo_and_locked_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            origin = td / "origin.git"
            subprocess.run(["git", "init", "--bare", str(origin)], capture_output=True, check=True)
            work = td / "work"
            def _git(cwd: Path, *args: str) -> str:
                return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()
            _git(td, "clone", str(origin), str(work))
            _git(work, "checkout", "-b", "main")
            _git(work, "config", "user.email", "test@example.com")
            _git(work, "config", "user.name", "Tester")
            wf = work / ".github" / "workflows" / "ci.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text("name: ci\n", encoding="utf-8")
            (work / "app.py").write_text("print(1)\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "init")
            base_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "-u", "origin", "main")

            local_clone = td / "local_clone"
            _git(td, "clone", str(origin), str(local_clone))

            _git(work, "checkout", "-b", "feat/base-drift", base_sha)
            (work / "other.txt").write_text("advance\n", encoding="utf-8")
            _git(work, "add", "other.txt"); _git(work, "commit", "-m", "advance base")
            drifted_base_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "feat/base-drift:refs/heads/main")

            _git(work, "checkout", "-b", "feat/rename-wf", base_sha)
            (work / "docs").mkdir(exist_ok=True)
            _git(work, "mv", ".github/workflows/ci.yml", "docs/ci-copy.yml")
            _git(work, "commit", "-m", "move wf")
            rename_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "feat/rename-wf:refs/pull/2/head")

            ok_ren, reason_ren = spog.check_auto_merge_governance_paths("oahcom/AiMemoryBrainArchitecture", 2, drifted_base_sha, rename_sha, repo_root=local_clone)
            self.assertFalse(ok_ren)
            self.assertIn("blocked_protected_governance_path:.github/workflows/ci.yml", reason_ren)

            missing_sha = "f" * 40
            ok_unk, reason_unk = spog.check_auto_merge_governance_paths("oahcom/AiMemoryBrainArchitecture", 3, drifted_base_sha, missing_sha, repo_root=local_clone)
            self.assertFalse(ok_unk)
            self.assertTrue(reason_unk.startswith("governance_path_unknown:"), reason_unk)
            self.assertEqual(auto_merge._gov_fail_result(3, missing_sha, reason_unk).status, "transient_error")

            # Criss-cross merge-base ambiguity fails closed.
            _git(work, "checkout", "-b", "cc_a", base_sha)
            (work / "a.txt").write_text("a\n", encoding="utf-8")
            _git(work, "add", "a.txt"); _git(work, "commit", "-m", "a")
            c_a = _git(work, "rev-parse", "HEAD")
            _git(work, "checkout", "-b", "cc_b", base_sha)
            (work / "b.txt").write_text("b\n", encoding="utf-8")
            _git(work, "add", "b.txt"); _git(work, "commit", "-m", "b")
            c_b = _git(work, "rev-parse", "HEAD")
            _git(work, "checkout", "-b", "cc_m1", c_a)
            _git(work, "merge", "--no-ff", "-m", "m1", c_b)
            m1 = _git(work, "rev-parse", "HEAD")
            _git(work, "checkout", "-b", "cc_m2", c_b)
            _git(work, "merge", "--no-ff", "-m", "m2", c_a)
            m2 = _git(work, "rev-parse", "HEAD")
            ok_cc, reason_cc = spog.check_auto_merge_governance_paths("oahcom/AiMemoryBrainArchitecture", 4, m1, m2, repo_root=work)
            self.assertFalse(ok_cc)
            self.assertIn("ambiguous_merge_base:count=2", reason_cc)

            # Locked recheck passes REMAINING timeout budget (never a fresh full locked_timeout).
            seen_to: list[float] = []
            def _slow_comments(*_a: object, **_kw: object):
                import time as _t
                _t.sleep(0.15)
                return []
            with mock.patch.object(auto_merge, "_fetch_and_verify_live_comments", side_effect=lambda *_a, **_kw: (_slow_comments(), (None, None))[1]), \
                 mock.patch("scripts.ci._single_pr_owner_gate.check_auto_merge_governance_paths", side_effect=lambda *_a, **kw: (seen_to.append(kw["timeout"]), (True, "ok"))[1]):
                err = auto_merge._locked_recheck_comments_and_governance(
                    REPO, 1, BASE_SHA, HEAD_SHA, trusted_logins=frozenset({"oahcom"}),
                    get_comments_fn=lambda *_a: [], get_pr_files_fn=lambda *_a: [],
                    session_verifier=lambda _m, _s: (True, "ok"), commit_ts=CREATED_AT,
                    locked_timeout=0.4, command=("gh",), repo_root=None,
                )
            self.assertIsNone(err)
            self.assertEqual(len(seen_to), 1)
            self.assertLess(seen_to[0], 0.35)

            # Locked recheck respects abort_event and cycle_deadline BEFORE falling back to transient_error.
            import threading as _th
            ev = _th.Event(); ev.set()
            with mock.patch.object(auto_merge, "_fetch_and_verify_live_comments", return_value=([], None)):
                res_ab = auto_merge._locked_recheck_comments_and_governance(
                    REPO, 1, BASE_SHA, HEAD_SHA, trusted_logins=frozenset({"oahcom"}),
                    get_comments_fn=lambda *_a: [], get_pr_files_fn=lambda *_a: [],
                    session_verifier=lambda _m, _s: (True, "ok"), commit_ts=CREATED_AT,
                    locked_timeout=5.0, command=("gh",), repo_root=None, abort_event=ev,
                )
            self.assertIsNotNone(res_ab)
            self.assertEqual(res_ab.status, "aborted")
            clk = {"t": 10.0}
            with mock.patch.object(auto_merge, "_fetch_and_verify_live_comments", side_effect=lambda *_a, **_kw: (clk.__setitem__("t", 20.0), ([], None))[1]):
                res_dl = auto_merge._locked_recheck_comments_and_governance(
                    REPO, 1, BASE_SHA, HEAD_SHA, trusted_logins=frozenset({"oahcom"}),
                    get_comments_fn=lambda *_a: [], get_pr_files_fn=lambda *_a: [],
                    session_verifier=lambda _m, _s: (True, "ok"), commit_ts=CREATED_AT,
                    locked_timeout=10.0, command=("gh",), repo_root=None, cycle_deadline=20.0, clock_fn=lambda: clk["t"],
                )
            self.assertIsNotNone(res_dl)
            self.assertEqual(res_dl.status, "skipped")

            # Expired timeout in check_auto_merge_governance_paths fails immediately without spawning gh api.
            gh_spawns = 0
            def _fake_gh_api(*_a: object, **_kw: object) -> str:
                nonlocal gh_spawns
                gh_spawns += 1
                return "{}"
            with mock.patch.object(spog, "_default_run_gh_api", side_effect=_fake_gh_api):
                ok_to, r_to = spog.check_auto_merge_governance_paths(REPO, 5, BASE_SHA, HEAD_SHA, timeout=0.0)
            self.assertFalse(ok_to)
            self.assertTrue(r_to.startswith("governance_path_unknown:GovernanceTransientError:timeout_before_gh_api"), r_to)
            self.assertEqual(gh_spawns, 0)

    def test_auto_merge_blocks_protected_governance_path(self) -> None:
        pr = {
            "number": 77, "title": "chore: edit workflow", "body": "body", "state": "OPEN",
            "createdAt": CREATED_AT, "baseRefName": "release/2026-12-27", "baseRefOid": BASE_SHA,
            "headRefName": "feat/wf", "headRefOid": HEAD_SHA, "isDraft": False, "isCrossRepository": False,
            "author": {"login": "oahcom"}, "labels": [{"name": "ready-for-release"}],
            "mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN",
        }
        comments = [{"user": {"login": "oahcom"}, "body": format_owner_gate_receipt(1, HEAD_SHA, "passed"), "createdAt": CREATED_AT}]
        merges: list[object] = []
        with mock.patch.object(auto_merge, "verify_review_evidence", return_value=(True, "ok")):
            res = auto_merge.maybe_auto_squash_merge(
                "oahcom/AiMemoryBrainArchitecture", pr, comments=comments, active_release_branch="release/2026-12-27",
                trusted_logins=frozenset({"oahcom"}), required_checks=("pytest",), session_verifier=lambda _m, _s: (True, "ok"),
                get_pr_fn=lambda _r, _n: dict(pr), get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _s: [{"id": 1, "name": "pytest", "status": "completed", "conclusion": "success", "app": {"id": 15368}, "created_at": CREATED_AT}],
                get_pr_files_fn=lambda _r, _n: [{"filename": ".github/workflows/ci.yml", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: (merges.append(cmd), subprocess.CompletedProcess(cmd, 0))[1],
            )
        self.assertEqual(res.status, "refused")
        self.assertIn("blocked_protected_governance_path", res.reason)
        self.assertEqual(merges, [])

    def test_deploy_budget_env_bounds_and_corrupt_profile_not_found_text(self) -> None:
        self.assertEqual(spog.resolve_min_deploy_budget_seconds({}), 360.0)
        for bad in ("300.0", "299.0", "1201.0", "nan", "bad"):
            with self.assertRaises(ValueError, msg=bad):
                spog.resolve_min_deploy_budget_seconds({spog.MIN_DEPLOY_BUDGET_ENV: bad})
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td)
            (pdir / "oahcom__bad.json").write_text(json.dumps({"note": "not found"}), encoding="utf-8")
            with self.assertRaises(rp.RepoProfileError):
                spog.resolve_effective_protected_paths(repo="oahcom/bad", profiles_dir=pdir)

    def test_repo_baseline_digest_mode_routing_bounds_and_single_fd_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td_raw:
            td = Path(td_raw)
            digest = td / "baseline_digest.json"
            base_env = {
                "AIMBA_BASELINE_MODE": "repo_baseline", "AIMBA_BASELINE_DIGEST_PATH": str(digest),
                "AIMBA_EXPECTED_REPO": REPO, "AIMBA_EXPECTED_MAIN_SHA": HEAD_SHA, "AIMBA_BASELINE_MAX_AGE_SECONDS": "3600",
            }
            self.assertEqual(disp._verify_baseline_digest(base_env), 4)
            digest.write_text("", encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 4)
            digest.write_text("{bad", encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 6)
            good_obj = {"repo": OTHER_REPO, "head_sha": HEAD_SHA, "required_contexts": ["pytest"], "architecture_red_lines": ["fail-closed"]}
            digest.write_text(json.dumps(good_obj), encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 7)
            # Explicit aimba_digest mode MUST NOT misroute even when JSON contains "repo".
            self.assertEqual(disp._verify_baseline_digest({
                "AIMBA_BASELINE_MODE": "aimba_digest", "AIMBA_BASELINE_DIGEST_PATH": str(digest),
                "AIMBA_EXPECTED_MAIN_SHA": HEAD_SHA, "AIMBA_BASELINE_MAX_AGE_SECONDS": "3600",
            }), 0)
            # max_age out of [60, 86400] rejected on BOTH modes.
            for bad_age in ("1", "86401"):
                self.assertEqual(disp._verify_baseline_digest(dict(base_env, AIMBA_BASELINE_MAX_AGE_SECONDS=bad_age)), 6)
                self.assertEqual(disp._verify_baseline_digest({
                    "AIMBA_BASELINE_MODE": "aimba_digest", "AIMBA_BASELINE_DIGEST_PATH": str(digest),
                    "AIMBA_EXPECTED_MAIN_SHA": HEAD_SHA, "AIMBA_BASELINE_MAX_AGE_SECONDS": bad_age,
                }), 6)
            good_obj["repo"] = REPO
            good_obj["head_sha"] = HEAD_SHA
            digest.write_text(json.dumps(good_obj), encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest(base_env), 0)
            old = os.path.getmtime(digest) - 7200
            os.utime(digest, (old, old))
            self.assertEqual(disp._verify_baseline_digest(base_env), 5)
            # Future mtime skew rejected with 5.
            fut = time_now = os.path.getmtime(digest) + 10000
            os.utime(digest, (fut, fut))
            self.assertEqual(disp._verify_baseline_digest(base_env), 5)
            os.utime(digest, (time_now - 10000 + 7200, time_now - 10000 + 7200))
            self.assertEqual(disp._verify_baseline_digest(dict(base_env, AIMBA_BASELINE_MODE="repo-baseline")), 6)
            if os.name != "nt":
                link = td / "link_digest.json"
                os.symlink(digest, link)
                self.assertEqual(disp._verify_baseline_digest(dict(base_env, AIMBA_BASELINE_DIGEST_PATH=str(link))), 6)
                md_link = td / "link_digest.md"
                os.symlink(digest, md_link)
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(md_link)}), 6)


if __name__ == "__main__":
    unittest.main()
