#!/usr/bin/env python3
"""Unit tests for zero-HOL isolation, CI deduplication, multi-comment fallback, parallel PR enrichment, and Gemini owner dispatch."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import chatgpt_eval_dispatch as ced
import release_approval as ra
import release_train_evidence as rte
from release_train_github import GitHubCLI
from release_train_integration import IntegrationAuditBlockedError
from release_train_selection import audit_and_replay_integration_branch


def _make_owner_db(db_path: Path, archive_dir: Path, *, sid: str, release_sha: str, owner: str, prompt: str, reply: str, provider: str = "gemini") -> Path:
    archive_dir.mkdir(parents=True, exist_ok=True)
    archive_file = archive_dir / f"{sid}.txt"
    archive_file.write_text(reply, encoding="utf-8")
    r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
    con = sqlite3.connect(db_path)
    con.execute(
        "CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
    )
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', ?, ?)",
        (
            sid,
            json.dumps({"account": "auto", "provider": provider, "prompt": prompt}),
            json.dumps({
                "conversation_id": sid,
                "provider": provider,
                "account": provider,
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": r_sha,
                "archive_path": str(archive_file),
                "archive_sha256": r_sha,
            }),
        ),
    )
    con.commit()
    con.close()
    return archive_file


class ReleaseTrainHolAndGeminiTests(unittest.TestCase):
    def test_verify_review_evidence_falls_through_to_valid_matching_sha_comment(self) -> None:
        head_sha = "a" * 40
        good = (
            '<!-- AIMBA_REVIEW_EVIDENCE: {"head_sha": "' + head_sha + '", "verdict": "APPROVE_2X", '
            '"worker_session": "11111111-1111-4111-8111-111111111111", '
            '"reviewer_1": "22222222-2222-4222-8222-222222222222", '
            '"reviewer_2": "33333333-3333-4333-8333-333333333333"} -->'
        )
        bad_newer = (
            '<!-- AIMBA_REVIEW_EVIDENCE: {"head_sha": "' + head_sha + '", "verdict": "APPROVE_2X", '
            '"worker_session": "11111111-1111-4111-8111-111111111111", '
            '"reviewer_1": "44444444-4444-4444-8444-444444444444", '
            '"reviewer_2": "55555555-5555-4555-8555-555555555555"} -->'
        )

        def verifier(ev, sha):
            if ev["reviewer_1"] == "22222222-2222-4222-8222-222222222222":
                return True, "ok"
            return False, "evicted snapshot"

        ok, reason = rte.verify_review_evidence(
            [good, bad_newer], head_sha, session_verifier=verifier, min_schema_version=1,
        )
        self.assertTrue(ok, reason)

        ok2, reason2 = rte.verify_review_evidence(
            [bad_newer], head_sha, session_verifier=verifier, min_schema_version=1,
        )
        self.assertFalse(ok2)
        self.assertIn("evicted snapshot", reason2)

    def test_verify_and_find_single_turn_gemini_owner_session_in_sqlite(self) -> None:
        sid = "aaaaaaaa-aaaa-5aaa-8aaa-aaaaaaaaaaaa"
        sha = "b" * 40
        prompt = f"Role: Owner A\nRelease SHA: {sha}\nPlease audit."
        p_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        reply = (
            f"AIMBA_RELEASE_APPROVAL:\n"
            f"owner: A\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            f"verdict: APPROVE\n"
            f"rejected_prs: none\n"
            f"summary: Verified cleanly\n"
        )
        approval, err = ra.parse_owner_approval(
            reply, expected_owner="A", expected_sha=sha, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNotNone(approval, err)
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "work.sqlite3"
            _make_owner_db(db_path, Path(td) / "archives", sid=sid, release_sha=sha, owner="A", prompt=prompt, reply=reply, provider="gemini")
            ok, reason = rte.verify_owner_session_in_sqlite(
                db_path, sid, sha, expected_owner="A", expected_approval=approval, expected_prompt_sha256=p_sha,
            )
            self.assertTrue(ok, reason)
            found = rte.find_verified_owner_session_in_sqlite(
                db_path, sha, expected_owner="A", expected_prompt_sha256=p_sha,
            )
            self.assertIsNotNone(found)
            self.assertEqual(found.session_id, sid)

            # Single-turn session.create without durable receipt must still fail closed
            db2 = Path(td) / "work2.sqlite3"
            _make_owner_db(db2, Path(td) / "archives2", sid=sid, release_sha=sha, owner="A", prompt="ping", reply=reply, provider="chatgpt")
            ok_cg, reason_cg = rte.verify_owner_session_in_sqlite(
                db2, sid, sha, expected_owner="A", expected_approval=approval, expected_prompt_sha256=p_sha,
            )
            self.assertFalse(ok_cg)
            self.assertIn("exactly 1 cold-start session.send", reason_cg)

    def test_chatgpt_eval_dispatch_gemini_primary_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "reply.txt"
            archive.write_text("GEMINI_OK", encoding="utf-8")

            class _FakeGeminiClient:
                def __init__(self):
                    self.calls = []

                def enqueue(self, **kw):
                    self.calls.append((kw["operation"], kw["arguments"]))
                    return {"job_id": "cgj_g1"}

                def get_job(self, **_kw):
                    return {
                        "status": "succeeded",
                        "conversation_id": "11111111-1111-5111-8111-111111111111",
                        "result": {"conversation_id": "11111111-1111-5111-8111-111111111111", "archive_path": str(archive)},
                    }

            fc = _FakeGeminiClient()
            cid, acct, reply = ced._dispatch_with_retry(
                fc, "audit prompt", env={"AIMBA_EVAL_PROVIDER": "gemini", "AIMBA_GEMINI_TRANSPORT": "so_mcp"},
                create_timeout=30, send_timeout=30, sleep_fn=lambda _: None,
            )
            self.assertEqual((cid, acct, reply), ("11111111-1111-5111-8111-111111111111", "gemini", "GEMINI_OK"))
            self.assertEqual(len(fc.calls), 1)
            self.assertEqual(fc.calls[0][0], "session.create")
            self.assertEqual(fc.calls[0][1]["provider"], "gemini")

            # Fallback to ChatGPT when Gemini bridge is unavailable
            class _FakeFallbackClient:
                def __init__(self):
                    self.calls = []

                def enqueue(self, **kw):
                    self.calls.append((kw["operation"], kw["arguments"]))
                    if kw["arguments"].get("provider") == "gemini":
                        raise RuntimeError("DEPENDENCY_UNAVAILABLE: no healthy gemini-bridge")
                    return {"job_id": f"cgj_{len(self.calls)}"}

                def get_job(self, **_kw):
                    return {"status": "succeeded", "conversation_id": "22222222-2222-4222-8222-222222222222", "result": {"conversation_id": "22222222-2222-4222-8222-222222222222", "account": "acct1"}}

                def read_session(self, **_kw):
                    return {"messages": [{"role": "assistant", "content": "CHATGPT_FALLBACK_OK"}]}

            fb = _FakeFallbackClient()
            cid2, acct2, reply2 = ced._dispatch_with_retry(
                fb, "audit prompt", env={"AIMBA_EVAL_PROVIDER": "gemini_with_chatgpt_fallback", "AIMBA_GEMINI_TRANSPORT": "so_mcp"},
                create_timeout=30, send_timeout=30, sleep_fn=lambda _: None,
            )
            self.assertEqual((cid2, acct2, reply2), ("22222222-2222-4222-8222-222222222222", "acct1", "CHATGPT_FALLBACK_OK"))
            self.assertEqual([c[0] for c in fb.calls], ["session.create", "session.create", "session.send"])

    def test_audit_and_replay_isolates_unverified_and_defers_ci(self) -> None:
        main_sha = "0" * 40
        good_sha = "1" * 40
        old_sha = "2" * 40
        bad_fix_sha = "3" * 40

        class _FakeGH:
            def _git_remote(self, _args, cwd=None):
                return ""

            def _run(self, args, cwd=None):
                if args[:3] == ["git", "rev-list", "--first-parent"]:
                    return f"{good_sha}\n{old_sha}\n{bad_fix_sha}\n"
                if args[:3] == ["git", "merge-base", "--is-ancestor"]:
                    return ""
                if args[:3] == ["git", "show", "-s"]:
                    return f"commit {args[-1][:6]}"
                return ""

            def get_pr_metadata_for_integration_audit(self, pr_num):
                if pr_num == 303:
                    return {
                        "number": 303,
                        "comments": [
                            {"body": f'<!-- AIMBA_REVIEW_EVIDENCE: {{"supersedes_commits": ["{old_sha}"]}} -->'}
                        ],
                    }
                return {"number": pr_num, "comments": []}

        verified = [
            {"commit": {"sha": good_sha}, "pr_meta": {"number": 301, "title": "good", "headRefOid": good_sha, "createdAt": "2026-12-10T00:00:00Z", "labels": [], "statusCheckRollup": [], "comments": []}},
            {"commit": {"sha": old_sha}, "pr_meta": {"number": 302, "title": "old", "headRefOid": old_sha, "createdAt": "2026-12-10T00:01:00Z", "labels": [], "statusCheckRollup": [], "comments": []}},
        ]
        unverified = [{"commit_sha": bad_fix_sha, "pr_number": 303, "reason": "bad verdict"}]
        ejected = []
        batch_state = {}
        pushed = []
        waited = []

        def fake_init(_staging, _main, vlist, _run, integration_ref=None, has_unverified=False):
            self.assertTrue(has_unverified)
            self.assertIsNone(integration_ref)
            # Only PR #301 survives; #302 was atomically isolated because unverified #303 supersedes it!
            self.assertEqual([item["pr_meta"]["number"] for item in vlist], [301])
            return good_sha, vlist, []

        base_sha, prs = audit_and_replay_integration_branch(
            _FakeGH(), "oahcom/AiMemoryBrainArchitecture", "/tmp", main_sha, "release/2026-12-10",
            "release-staging/2026-12-10", ("rt-gates",),
            timeout_per_pr=60, integration_sess_verifier=None, ejected=ejected,
            push_staging_fn=lambda: pushed.append(True),
            fetch_release_branch_fn=lambda *_a: "refs/remotes/origin/release/2026-12-10",
            audit_integrated_commits_fn=lambda *_a, **_k: (verified, unverified),
            invoke_audit_fn=lambda fn, *_a, **_k: fn(),
            emit_diagnostics_fn=lambda *_a: None,
            initialize_staging_branch_fn=fake_init,
            eject_replay_failures_fn=lambda *_a: None,
            resolve_pr_number_by_commit_sha_fn=lambda *_a, **_k: None,
            wait_for_checks_fn=lambda *_a, **_k: (waited.append(True), (True, []))[1],
            batch_state=batch_state,
            isolate_unverified=True,
            defer_ci_to_promotion=True,
        )
        self.assertEqual(base_sha, good_sha)
        self.assertEqual([p.number for p in prs], [301])
        self.assertTrue(batch_state["partial_batch"])
        self.assertEqual(len(ejected), 2)
        self.assertEqual(pushed, [])
        self.assertEqual(waited, [])

        # Still fails closed if ZERO verified commits remain
        with self.assertRaises(IntegrationAuditBlockedError):
            audit_and_replay_integration_branch(
                _FakeGH(), "oahcom/AiMemoryBrainArchitecture", "/tmp", main_sha, "release/2026-12-10",
                "release-staging/2026-12-10", ("rt-gates",),
                timeout_per_pr=60, integration_sess_verifier=None, ejected=[],
                push_staging_fn=lambda: None,
                fetch_release_branch_fn=lambda *_a: "refs/remotes/origin/release/2026-12-10",
                audit_integrated_commits_fn=lambda *_a, **_k: ([], unverified),
                invoke_audit_fn=lambda fn, *_a, **_k: fn(),
                emit_diagnostics_fn=lambda *_a: None,
                initialize_staging_branch_fn=fake_init,
                eject_replay_failures_fn=lambda *_a: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_k: None,
                wait_for_checks_fn=lambda *_a, **_k: (True, []),
                isolate_unverified=True,
            )

    def test_list_ready_prs_orders_status_checks_by_latest_timestamp(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=True)
        pr_list_json = json.dumps([
            {"number": 10, "title": "t10", "headRefOid": "a" * 40, "baseRefName": "main", "isDraft": False, "labels": [], "createdAt": "2026-12-10T00:00:00Z"},
            {"number": 11, "title": "t11", "headRefOid": "b" * 40, "baseRefName": "main", "isDraft": False, "labels": [], "createdAt": "2026-12-10T00:01:00Z"},
        ])
        view_10 = json.dumps({
            "headRefOid": "a" * 40,
            "statusCheckRollup": [
                {"name": "rt-gates", "conclusion": "SUCCESS", "completedAt": "2026-12-10T02:00:00Z"},
                {"name": "rt-gates", "conclusion": "FAILURE", "completedAt": "2026-12-10T01:00:00Z"},
            ],
            "comments": [],
        })
        view_11 = json.dumps({"headRefOid": "b" * 40, "statusCheckRollup": [], "comments": []})

        def fake_run(args, **_kw):
            if args[:3] == ["gh", "pr", "list"]:
                return pr_list_json
            if args[:4] == ["gh", "pr", "view", "10"]:
                return view_10
            if args[:4] == ["gh", "pr", "view", "11"]:
                return view_11
            raise AssertionError(f"unexpected args {args}")

        with mock.patch.object(gh, "_run_with_transient_retry", side_effect=fake_run):
            cands = gh.list_ready_prs()
        self.assertEqual([c.number for c in cands], [10, 11])
        self.assertEqual(cands[0].checks["rt-gates"], "success")




class TestStagingReuseCompletedAndCancelGuard(unittest.TestCase):
    def test_is_ci_queue_timeout_accepts_all_cancelled_and_rejects_code_failure(self) -> None:
        from scripts.ci.release_train_promotion_split import _is_ci_queue_timeout

        self.assertTrue(_is_ci_queue_timeout([
            "BMCP conformance suite (hard gate):cancelled",
            "rust-workspace-test:cancelled",
        ]))
        self.assertTrue(_is_ci_queue_timeout([
            "timeout after 2700s: rust-workspace-test",
            "rt-gates:cancelled",
        ]))
        self.assertFalse(_is_ci_queue_timeout([
            "rust-workspace-test:failure",
            "rt-gates:cancelled",
        ]))
        self.assertFalse(_is_ci_queue_timeout([]))

    def test_discover_reusable_staging_shas_prioritizes_completed_success_and_skips_cancelled(self) -> None:
        import json as _json
        import os
        import subprocess
        import types
        from datetime import datetime, timezone
        from scripts.ci.release_train_promotion_entry import promote_approved_candidates

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=td, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=td, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=td, check=True)
            (root / "base.txt").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "add", "base.txt"], cwd=td, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=td, check=True)
            main_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()

            subprocess.run(["git", "checkout", "-q", "-B", "pr-1", main_sha], cwd=td, check=True)
            (root / "unverified.txt").write_text("unv\n", encoding="utf-8")
            subprocess.run(["git", "add", "unverified.txt"], cwd=td, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "chore: unverified blocker"], cwd=td, check=True)
            (root / "a.txt").write_text("a\n", encoding="utf-8")
            subprocess.run(["git", "add", "a.txt"], cwd=td, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "feat: pr 1"], cwd=td, check=True)
            pr_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()

            # Build a patch-equivalent completed-success staging commit (different timestamp -> distinct SHA)
            subprocess.run(["git", "checkout", "-q", "-B", "tmp-good", main_sha], cwd=td, check=True)
            env = {**os.environ, "GIT_COMMITTER_DATE": "2026-12-10T12:00:00Z", "GIT_AUTHOR_DATE": "2026-12-10T12:00:00Z"}
            subprocess.run(["git", "cherry-pick", pr_sha], cwd=td, check=True, env=env)
            good_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()

            # Build another patch-equivalent cancelled staging commit
            subprocess.run(["git", "checkout", "-q", "-B", "tmp-bad", main_sha], cwd=td, check=True)
            env2 = {**os.environ, "GIT_COMMITTER_DATE": "2026-12-10T12:10:00Z", "GIT_AUTHOR_DATE": "2026-12-10T12:10:00Z"}
            subprocess.run(["git", "cherry-pick", pr_sha], cwd=td, check=True, env=env2)
            bad_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
            subprocess.run(["git", "checkout", "-q", "main"], cwd=td, check=True)

            pushed_refs = []

            class _FakeGH:
                def _run(self, argv, cwd=None):
                    return main_sha

                def _run_with_transient_retry(self, argv):
                    return _json.dumps({
                        "workflow_runs": [
                            {"head_sha": good_sha, "head_branch": "release-staging/split-2026-12-10-good111111"},
                        ]
                    })

                def _git_remote(self, subargs, cwd=None, timeout=None):
                    if subargs[:3] == ["fetch", "origin", "main"]:
                        (root / ".git" / "FETCH_HEAD").write_text(f"{main_sha}\t\tbranch 'main' of origin\n", encoding="utf-8")
                        return ""
                    if subargs[0] == "ls-remote" and subargs[-1].endswith("-*"):
                        return f"{bad_sha}\trefs/heads/release-staging/split-2026-12-10-bad2222222\n"
                    if subargs[0] == "ls-remote":
                        return ""
                    if subargs[0] == "push":
                        pushed_refs.append(subargs)
                    return ""

                def get_check_runs(self, sha):
                    if sha == good_sha:
                        return [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
                    if sha == bad_sha:
                        return [{"name": "rust-workspace-test", "status": "completed", "conclusion": "cancelled", "app": {"id": 15368}}]
                    return []

            seen_owner_branches = []

            def _capture_owner_cb(target_sha, prs, split_branch=None, **_kw):
                seen_owner_branches.append(split_branch)
                return (
                    target_sha,
                    types.SimpleNamespace(approved=True, rejected_prs=(), status="approved", owners=()),
                    prs,
                )

            pr = types.SimpleNamespace(number=1, head_sha=pr_sha, comments=[], title="feat: pr 1")
            res = promote_approved_candidates(
                _FakeGH(),
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=td,
                lock_path=root / "lock",
                today_branch="release/2026-12-10",
                tag_base="v2026.12.10",
                expected_main_sha=main_sha,
                accepted_prs=[1],
                candidate_prs=[pr],
                required_checks=["rust-workspace-test"],
                review_verifier=lambda *a, **kw: (True, "ok"),
                session_verifier=None,
                batch_size=64,
                timeout_per_pr=60,
                now=datetime(2026, 12, 10, 13, 0, tzinfo=timezone.utc),
                wait_for_checks=lambda *a, **kw: (False, ["should not poll"]),
                on_promotion_started=lambda: None,
                write_tx_checkpoint=lambda *a, **kw: None,
                clear_tx_checkpoint=lambda *a, **kw: None,
                run_phase2_promotion=lambda *a, **kw: "v2026.12.10-r2",
                owner_approval_callback=_capture_owner_cb,
                integrated_pr_numbers=[1],
                integrated_commit_shas={1: pr_sha},
            )
            self.assertTrue(res.promoted)
            self.assertEqual(res.promoted_main, good_sha)
            self.assertEqual(pushed_refs, [], "should reuse completed CI-green commit with zero push")
            self.assertEqual(
                seen_owner_branches,
                ["release-staging/split-2026-12-10-good111111"],
                "Owner prompts must receive the actual remote staging branch, not an unpushed ghost branch",
            )




class TestSingleTurnCreateArchiveProvenance(unittest.TestCase):
    def test_single_turn_create_with_archive_sha256_verifies_fail_closed(self) -> None:
        import hashlib, json, sqlite3, tempfile
        from pathlib import Path
        from scripts.ci import release_approval as ra
        from scripts.ci.release_train_evidence import (
            find_verified_owner_session_in_sqlite,
            verify_owner_session_in_sqlite,
        )

        sha = "c" * 40
        sid = "6b1aa465-4170-83ee-9e94-759c3e0eff51"
        prompt = f"Release review for Owner B on target {sha}"
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        reply = (
            "# reply header\n\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: verified single-turn create archive\n"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "reply.md"
            ap.write_text(reply, encoding="utf-8")
            a_sha = hashlib.sha256(ap.read_bytes()).hexdigest()
            db = root / "work-items.sqlite3"
            con = sqlite3.connect(str(db))
            con.execute(
                "CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', ?, ?)",
                (
                    sid,
                    json.dumps({"account": "auto", "provider": "gemini", "prompt": prompt}),
                    json.dumps({
                        "conversation_id": sid,
                        "account": "acct3",
                        "reply_state": "captured",
                        "receipt_durable": True,
                        "archive_path": str(ap),
                        "archive_sha256": a_sha,
                        "archive_size": len(reply.encode("utf-8")),
                    }),
                ),
            )
            con.commit()
            con.close()

            parsed, err = ra.parse_owner_approval(
                reply, expected_owner="B", expected_sha=sha,
                expected_session_id=sid, require_expected_session_id=True,
            )
            self.assertIsNotNone(parsed, err)
            ok, reason = verify_owner_session_in_sqlite(
                db, sid, sha, expected_owner="B", expected_approval=parsed,
                comment_body=reply, expected_prompt_sha256=prompt_sha,
            )
            self.assertTrue(ok, reason)
            found = find_verified_owner_session_in_sqlite(
                db, sha, expected_owner="B", expected_prompt_sha256=prompt_sha,
            )
            self.assertIsNotNone(found)
            self.assertEqual(found.session_id, sid)




class TestDirectGeminiNeonReceiptLedger(unittest.TestCase):
    def test_direct_gemini_dispatch_persists_immutable_receipt_and_verifies_fail_closed(self) -> None:
        import hashlib, os, sqlite3, tempfile
        from pathlib import Path
        from scripts.ci import release_approval as ra
        from scripts.ci.release_train_evidence import (
            find_verified_owner_session_in_sqlite,
            verify_owner_session_in_sqlite,
        )
        from scripts.ci.release_train_gemini_receipts import dispatch_gemini_bridge_with_receipt

        sha = "d" * 40
        prompt = f"Release review for Owner B on target {sha}"
        p_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        reply = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: verified via Gemini Neon direct receipt\n"
        )
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            con = sqlite3.connect(str(db))
            con.execute("CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)")
            con.commit()
            con.close()
            os.chmod(db, 0o600)

            chosen = []
            def fake_probe(u: str):
                return {"url": u, "liveClients": 3, "idleClients": 0 if u.endswith(":3391") else 2, "inFlight": 0}
            def fake_send(u: str, **kw):
                chosen.append(u)
                return {"ok": True, "reply": reply, "chatId": "neon-chat-1", "model": "Neon", "mode": "task"}

            sid, acct, out_reply = dispatch_gemini_bridge_with_receipt(
                prompt, session_db=db,
                env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                probe_fn=fake_probe, send_fn=fake_send,
            )
            self.assertEqual((chosen, acct, out_reply), (["http://127.0.0.1:3392"], "gemini", reply))

            parsed, err = ra.parse_owner_approval(
                out_reply, expected_owner="B", expected_sha=sha,
                expected_session_id=sid, require_expected_session_id=True,
            )
            self.assertIsNotNone(parsed, err)
            ok, reason = verify_owner_session_in_sqlite(
                db, sid, sha, expected_owner="B", expected_approval=parsed, expected_prompt_sha256=p_sha,
            )
            self.assertTrue(ok, reason)
            found = find_verified_owner_session_in_sqlite(
                db, sha, expected_owner="B", expected_prompt_sha256=p_sha,
            )
            self.assertIsNotNone(found)
            self.assertEqual(found.session_id, sid)

            # Tamper archive -> must Fail-Closed
            ap = db.parent / "aimba-gemini-receipts" / "archives" / f"reply-{sid}.md"
            ap.write_text(reply + "tampered", encoding="utf-8")
            ok_bad, reason_bad = verify_owner_session_in_sqlite(
                db, sid, sha, expected_owner="B", expected_approval=parsed, expected_prompt_sha256=p_sha,
            )
            self.assertFalse(ok_bad)
            self.assertIn("tampered", reason_bad)




class TestGeminiBridgeHAFailoverAndReplyGuard(unittest.TestCase):
    def test_failover_on_too_many_tasks_and_sidebar_scrape(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            prompt = (
                "Owner E review\nAIMBA_RELEASE_APPROVAL:\n"
                "owner: E\nrelease_sha: " + "a" * 40 + "\n"
            )
            valid_reply = (
                "Verified.\n\nAIMBA_RELEASE_APPROVAL:\n"
                "owner: E\nrelease_sha: " + "a" * 40 + "\n"
                "session_id: NOT_AVAILABLE\nverdict: APPROVE\n"
                "rejected_prs: none\nsummary: Verified all 24 Owner E files cleanly.\n"
            )
            tried: list[str] = []

            def fake_probe(url: str):
                if url.endswith(":3391"):
                    return {"url": url, "liveClients": 5, "idleClients": 5, "inFlight": 0}
                if url.endswith(":3392"):
                    return {"url": url, "liveClients": 3, "idleClients": 3, "inFlight": 0}
                return None

            def fake_send(url: str, **kw):
                tried.append(url)
                if url.endswith(":3391"):
                    return {
                        "ok": True,
                        "reply": "You have too many tasks running (limit: 15). Please wait for some to complete before starting a new one.",
                        "model": "Neon",
                        "mode": "task",
                    }
                return {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task", "chatId": "ok2"}

            sid, prov, rep = gr.dispatch_gemini_bridge_with_receipt(
                prompt,
                session_db=session_db,
                env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                probe_fn=fake_probe,
                send_fn=fake_send,
            )
            self.assertEqual(prov, "gemini")
            self.assertEqual(tried, ["http://127.0.0.1:3391", "http://127.0.0.1:3392"])
            self.assertIn("verdict: APPROVE", rep)
            self.assertTrue(len(sid) == 36)

    def test_all_nodes_sidebar_scrape_raises_retryable_without_persisting_garbage(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            prompt = "Owner D review\nAIMBA_RELEASE_APPROVAL:\nowner: D\n"

            with self.assertRaises(RuntimeError) as ctx:
                gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                    probe_fn=lambda u: {"url": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                    send_fn=lambda u, **kw: {
                        "ok": True,
                        "reply": "Rmc\nResuming your active session\nGemini 说\n",
                        "model": "Neon",
                        "mode": "task",
                    },
                )
            self.assertIn("HTTP 503 Service Unavailable", str(ctx.exception))
            self.assertTrue(ra._is_retryable_owner_eval_error(ctx.exception))
            self.assertFalse(gr.receipts_db_path_for(session_db).exists())

    def test_default_bridge_urls_timeout_and_retry_contract(self) -> None:
        import scripts.ci.release_train_gemini_receipts as gr

        self.assertEqual(
            gr.parse_gemini_bridge_urls({}),
            ["http://127.0.0.1:3391", "http://127.0.0.1:3392", "http://127.0.0.1:3393"],
        )
        self.assertEqual(gr.DEFAULT_GEMINI_TIMEOUT_MS, 420_000)
        self.assertEqual(gr.MAX_GEMINI_FAILOVER_BUDGET_MS, 840_000)

        for retryable_msg in (
            "Gemini bridge transient failure across all healthy nodes (HTTP 503 Service Unavailable): busy",
            "HTTP Error 502: Bad Gateway",
            "503: Service Unavailable",
            "504: Gateway Timeout",
            "RESOURCE_EXHAUSTED: quota",
            "You have too many tasks running (limit: 15)",
            "GEMINI_TASK_LIMIT reached",
        ):
            with self.subTest(retryable_msg=retryable_msg):
                self.assertTrue(ra._is_retryable_owner_eval_error(RuntimeError(retryable_msg)))

        for fatal_msg in (
            "HTTP 401 Unauthorized",
            "HTTP 403 Forbidden",
            "Dispatcher did not emit verified_conversation_id on stderr",
            "Owner B: approval mismatch",
        ):
            with self.subTest(fatal_msg=fatal_msg):
                self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError(fatal_msg)))

    def test_structured_approval_guard_rejects_malformed_or_mismatched_reply_before_persist(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "e" * 40
        prompt = f"Owner E review\nAIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\n"
        bad_replies = [
            "Looks great, ship it!",  # no block at all (no Gemini said suffix needed)
            f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all owner E invariants cleanly.\n",
            f"AIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {'f' * 40}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all owner E invariants cleanly.\n",
            f"AIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: LGTM\n",
        ]
        for idx, bad_reply in enumerate(bad_replies):
            with self.subTest(case=idx), tempfile.TemporaryDirectory() as td:
                session_db = Path(td) / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)
                with self.assertRaises(RuntimeError) as ctx:
                    gr.dispatch_gemini_bridge_with_receipt(
                        prompt,
                        session_db=session_db,
                        env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"},
                        probe_fn=lambda u: {"url": u, "instanceId": "i1", "liveClients": 2, "idleClients": 2, "inFlight": 0},
                        send_fn=lambda u, **kw: {"ok": True, "reply": bad_reply, "model": "Neon", "mode": "task"},
                    )
                self.assertTrue(ra._is_retryable_owner_eval_error(ctx.exception))
                self.assertFalse(gr.receipts_db_path_for(session_db).exists())

    def test_instance_id_dedup_and_thread_safe_slot_reservation(self) -> None:
        import os
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "a" * 40
        prompt = f"Owner E review\nAIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\n"
        valid_reply = (
            f"Verified.\n\nAIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified all module invariants and rollback paths cleanly.\n"
        )
        # :3391 and :3399 share instanceId="inst-1" -> :3399 MUST be deduplicated out
        inst_map = {
            "http://127.0.0.1:3391": "inst-1",
            "http://127.0.0.1:3399": "inst-1",
            "http://127.0.0.1:3392": "inst-2",
            "http://127.0.0.1:3393": "inst-3",
        }
        ranked = gr._rank_healthy_gemini_bridges(
            list(inst_map.keys()),
            probe_fn=lambda u: {"url": u, "instanceId": inst_map[u], "liveClients": 5, "idleClients": 5, "inFlight": 0},
        )
        self.assertEqual(ranked, ["http://127.0.0.1:3391", "http://127.0.0.1:3392", "http://127.0.0.1:3393"])

        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            barrier = threading.Barrier(3, timeout=5.0)
            chosen_urls: list[str] = []
            lock = threading.Lock()

            def concurrent_send(url: str, **_kw):
                with lock:
                    chosen_urls.append(url)
                barrier.wait()
                return {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task", "chatId": "c"}

            def run_one():
                return gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": ",".join(inst_map.keys())},
                    probe_fn=lambda u: {"url": u, "instanceId": inst_map[u], "liveClients": 5, "idleClients": 5, "inFlight": 0},
                    send_fn=concurrent_send,
                )

            with ThreadPoolExecutor(max_workers=3) as pool:
                futs = [pool.submit(run_one) for _ in range(3)]
                results = [f.result(timeout=10.0) for f in futs]

            self.assertEqual(len(results), 3)
            self.assertEqual(sorted(chosen_urls), ["http://127.0.0.1:3391", "http://127.0.0.1:3392", "http://127.0.0.1:3393"])
            self.assertEqual(gr._LOCAL_IN_FLIGHT, {})

    def test_read_timeout_does_not_duplicate_submit_while_conn_refused_fails_over(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "b" * 40
        prompt = f"Owner C review\nAIMBA_RELEASE_APPROVAL:\nowner: C\nrelease_sha: {sha}\n"
        valid_reply = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: C\nrelease_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified Owner C boundary invariants without regressions.\n"
        )
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)

            # 1) Client-side read TimeoutError MUST abort failover immediately (zero duplicate submit to :3392)
            tried_timeout: list[str] = []

            def timeout_on_first(url: str, **_kw):
                tried_timeout.append(url)
                raise TimeoutError("timed out reading response")

            with self.assertRaisesRegex(RuntimeError, "aborted failover to prevent duplicate submission"):
                gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                    probe_fn=lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                    send_fn=timeout_on_first,
                )
            self.assertEqual(len(tried_timeout), 1)
            self.assertEqual(gr._LOCAL_IN_FLIGHT, {})

            # 2) ConnectionRefusedError IS definite non-execution -> fails over cleanly to second node
            tried_conn: list[str] = []

            def refuse_then_ok(url: str, **_kw):
                tried_conn.append(url)
                if url.endswith(":3391"):
                    raise ConnectionRefusedError("connection refused")
                return {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task", "chatId": "ok-2"}

            _sid, prov, _rep = gr.dispatch_gemini_bridge_with_receipt(
                prompt,
                session_db=session_db,
                env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                probe_fn=lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                send_fn=refuse_then_ok,
            )
            self.assertEqual(prov, "gemini")
            self.assertEqual(tried_conn, ["http://127.0.0.1:3391", "http://127.0.0.1:3392"])

            # 3) Wall-clock failover budget exhaustion stops attempting remaining nodes
            clock = {"t": 0.0}
            tried_budget: list[str] = []

            def slow_refuse(url: str, **_kw):
                tried_budget.append(url)
                clock["t"] += 850.0
                raise ConnectionRefusedError("down")

            with self.assertRaisesRegex(RuntimeError, "budget"):
                gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                    probe_fn=lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                    send_fn=slow_refuse,
                    clock_fn=lambda: clock["t"],
                )
            self.assertEqual(len(tried_budget), 1)

    def test_model_sanitization_chat_id_url_extraction_and_orphan_archive_cleanup(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "c" * 40
        prompt = f"Owner F review\nAIMBA_RELEASE_APPROVAL:\nowner: F\nrelease_sha: {sha}\n"
        valid_reply = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: F\nrelease_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified Owner F storage invariants and clean rollback.\n"
        )
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)

            sid, _, _ = gr.dispatch_gemini_bridge_with_receipt(
                prompt,
                session_db=session_db,
                env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"},
                probe_fn=lambda u: {"url": u, "instanceId": "i1", "liveClients": 2, "idleClients": 2, "inFlight": 0},
                send_fn=lambda u, **_kw: {
                    "ok": True,
                    "reply": valid_reply,
                    "model": "Gemini Neon\nkeyboard_arrow_down",
                    "mode": "task",
                    "chatId": "",
                    "url": "https://gemini.google.com/app/9ab12cd34ef56",
                },
            )
            r_db = gr.receipts_db_path_for(session_db)
            con = sqlite3.connect(str(r_db))
            try:
                row = con.execute(
                    "SELECT model, bridge_chat_id FROM gemini_owner_receipts WHERE session_id=?", (sid,)
                ).fetchone()
            finally:
                con.close()
            self.assertEqual(row, ("Gemini Neon", "9ab12cd34ef56"))

            # Simulated DB INSERT failure MUST clean up newly written orphan archive file
            archives_dir = r_db.parent / gr.ARCHIVES_DIR_NAME
            before_archives = sorted(p.name for p in archives_dir.iterdir())
            with mock.patch.object(gr, "_init_receipts_db", side_effect=sqlite3.OperationalError("disk full")):
                with self.assertRaises(sqlite3.OperationalError):
                    gr.dispatch_gemini_bridge_with_receipt(
                        prompt,
                        session_db=session_db,
                        env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"},
                        probe_fn=lambda u: {"url": u, "instanceId": "i1", "liveClients": 2, "idleClients": 2, "inFlight": 0},
                        send_fn=lambda u, **_kw: {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task"},
                    )
            after_archives = sorted(p.name for p in archives_dir.iterdir())
            self.assertEqual(after_archives, before_archives, "Orphan archive must be removed on DB failure")

    def test_probe_health_extracts_instance_id_and_discover_logs_warnings_instead_of_silent_pass(self) -> None:
        import io
        import types
        from contextlib import redirect_stderr
        from datetime import datetime, timezone
        import subprocess
        import scripts.ci.release_train_gemini_receipts as gr
        from scripts.ci.release_train_promotion_entry import promote_approved_candidates

        class _FakeResp:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return b'{"ok":true,"extensionConnected":true,"liveClients":4,"idleClients":3,"inFlight":1,"instanceId":"inst-xyz"}'

        class _FakeOpener:
            def open(self, req, timeout=None):
                return _FakeResp()

        with mock.patch.object(gr, "_no_proxy_opener", return_value=_FakeOpener()):
            info = gr.probe_gemini_bridge_health("http://127.0.0.1:3391")
        self.assertEqual(
            info,
            {"url": "http://127.0.0.1:3391", "instanceId": "inst-xyz", "liveClients": 4, "idleClients": 3, "inFlight": 1},
        )

        # Verify _discover_reusable_staging_shas logs WARNING on stderr instead of silent except Exception: pass
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=td, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=td, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=td, check=True)
            (root / "base.txt").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "add", "base.txt"], cwd=td, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=td, check=True)
            main_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
            (root / "a.txt").write_text("a\n", encoding="utf-8")
            subprocess.run(["git", "add", "a.txt"], cwd=td, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "pr 1"], cwd=td, check=True)
            pr_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True).strip()
            subprocess.run(["git", "checkout", "-q", "main"], cwd=td, check=True)

            class _WarnGH:
                def _run(self, argv, cwd=None):
                    return main_sha
                def _run_with_transient_retry(self, argv):
                    raise RuntimeError("actions api 503")
                def _git_remote(self, subargs, cwd=None, timeout=None):
                    if subargs[:3] == ["fetch", "origin", "main"]:
                        (root / ".git" / "FETCH_HEAD").write_text(f"{main_sha}\t\tbranch 'main' of origin\n", encoding="utf-8")
                        return ""
                    if subargs[0] == "ls-remote" and subargs[-1].endswith("-*"):
                        raise RuntimeError("ls-remote transient error")
                    return ""
                def get_check_runs(self, sha):
                    return []

            buf = io.StringIO()
            pr = types.SimpleNamespace(number=1, head_sha=pr_sha, comments=[], title="feat: pr 1")
            with redirect_stderr(buf):
                promote_approved_candidates(
                    _WarnGH(), repo="oahcom/AiMemoryBrainArchitecture", repo_dir=td,
                    lock_path=root / "lock", today_branch="release/2026-12-10", tag_base="v2026.12.10",
                    expected_main_sha=main_sha, accepted_prs=[1], candidate_prs=[pr],
                    required_checks=["rust-workspace-test"],
                    review_verifier=lambda *a, **kw: (True, "ok"), session_verifier=None,
                    batch_size=64, timeout_per_pr=60, now=datetime(2026, 12, 10, 13, 0, tzinfo=timezone.utc),
                    wait_for_checks=lambda *a, **kw: (True, []),
                    on_promotion_started=lambda: None,
                    write_tx_checkpoint=lambda *a, **kw: None, clear_tx_checkpoint=lambda *a, **kw: None,
                    run_phase2_promotion=lambda *a, **kw: "v2026.12.10-r1",
                    owner_approval_callback=lambda target_sha, prs, *_a, **_kw: (
                        target_sha, types.SimpleNamespace(approved=True, rejected_prs=(), status="approved", owners=()), prs
                    ),
                    integrated_pr_numbers=[1], integrated_commit_shas={1: pr_sha},
                )
            err_text = buf.getvalue()
            self.assertIn("WARNING: failed to query actions/runs", err_text)
            self.assertIn("WARNING: failed to list remote reusable staging branches", err_text)

    def test_isolate_unverified_with_atomic_bundles_propagates_metadata_error_fail_closed(self) -> None:
        from scripts.ci.release_train_common import isolate_unverified_with_atomic_bundles

        verified = [{"commit": {"sha": "1" * 40}, "pr_meta": {"number": 10, "headRefOid": "1" * 40}}]
        unverified = [{"commit_sha": "2" * 40, "pr_number": 11, "reason": "missing evidence"}]
        with self.assertRaisesRegex(RuntimeError, "github api 503"):
            isolate_unverified_with_atomic_bundles(
                verified,
                unverified,
                get_pr_meta=lambda _pr: (_ for _ in ()).throw(RuntimeError("github api 503")),
                ejected=[],
            )


class TestPromotionSplitQueueAndStagingReuse(unittest.TestCase):
    def test_ci_queue_timeout_aborts_without_false_bisection(self) -> None:
        """Queue starvation timeout must fail closed immediately instead of bisecting healthy commits."""
        import subprocess
        from scripts.ci.release_train_promotion_split import (
            CIQueueTimeoutError,
            PromotionCandidate,
            isolate_and_build_promotion_head,
        )

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()

            def git(*args):
                return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            (repo / "base.txt").write_text("base\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            cands = []
            for i in range(4):
                (repo / f"f{i}.txt").write_text(f"v{i}\n", encoding="utf-8")
                git("add", ".")
                git("commit", "-m", f"feat #{i+1}")
                sha = git("rev-parse", "HEAD")
                cands.append(PromotionCandidate(sha=sha, pr_number=100 + i, head_sha=sha, is_open_pr=False))
            git("checkout", "-B", "main", base_sha)

            calls = []

            def fake_verify_timeout(cand_sha, subset):
                calls.append(len(subset))
                return False, ["timeout after 2700s: rust-workspace-test:queued, rt-gates:queued"]

            with self.assertRaisesRegex(CIQueueTimeoutError, "skipping bisection"):
                isolate_and_build_promotion_head(
                    cands,
                    base_sha=base_sha,
                    staging_branch="release-staging/test-timeout",
                    repo_dir=str(repo),
                    verify_candidate_ci=fake_verify_timeout,
                    batch_size=64,
                )
            self.assertEqual(calls, [4], f"expected single call with zero bisection, got {calls}")

    def test_reusable_patch_equivalent_staging_tip_skips_recherry_pick(self) -> None:
        """Patch-equivalent existing staging commit on exact base_sha is reused without new SHA churn."""
        import subprocess
        from scripts.ci.release_train_promotion_split import (
            PromotionCandidate,
            isolate_and_build_promotion_head,
        )

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()

            def git(*args, env=None):
                return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True, env=env).stdout.strip()

            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            (repo / "base.txt").write_text("base\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            git("checkout", "-b", "release/2026-12-10")
            (repo / "unver.txt").write_text("skip\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "unverified")
            cands = []
            for i in (1, 2):
                (repo / f"v{i}.txt").write_text(f"val-{i}\n", encoding="utf-8")
                git("add", ".")
                git("commit", "-m", f"verified #{i}")
                sha = git("rev-parse", "HEAD")
                cands.append(PromotionCandidate(sha=sha, pr_number=200 + i, head_sha=sha, is_open_pr=False))

            git("checkout", "-b", "prev-staging", base_sha)
            for c in cands:
                git("cherry-pick", "-x", c.sha)
            prev_tip = git("rev-parse", "HEAD")
            git("checkout", "main")

            seen_shas = []

            def fake_verify_ci(cand_sha, subset):
                seen_shas.append(cand_sha)
                return True, []

            final_sha, accepted, ejected = isolate_and_build_promotion_head(
                cands,
                base_sha=base_sha,
                staging_branch="release-staging/split-new",
                repo_dir=str(repo),
                verify_candidate_ci=fake_verify_ci,
                batch_size=64,
                reusable_staging_shas=(prev_tip,),
            )
            self.assertEqual(final_sha, prev_tip)
            self.assertEqual(seen_shas, [prev_tip])
            self.assertEqual([c.pr_number for c in accepted], [201, 202])
            self.assertEqual(ejected, [])


if __name__ == "__main__":
    unittest.main()
