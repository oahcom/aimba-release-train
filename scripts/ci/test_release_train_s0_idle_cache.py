#!/usr/bin/env python3
"""Unit tests for S0-1 (release protection / rollover dedup & TTL cache) and S0-2 (fail-closed receipt verify LRU cache)."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.ci._release_train_turbo_helpers as turbo_helpers
import scripts.ci.owner_verdict as ov
import scripts.ci.release_train_receipt_ledger as ledger
from scripts.ci.release_train_github import GitHubCLI


def _init_so_mcp_db(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path))
    con.execute(
        "CREATE TABLE chatgpt_jobs ("
        "id TEXT, conversation_id TEXT, operation TEXT, status TEXT, "
        "arguments_json TEXT, result_json TEXT)"
    )
    con.execute(
        "CREATE TABLE chatgpt_conversation_snapshots ("
        "conversation_id TEXT, messages_json TEXT)"
    )
    con.commit()
    return con


def _seed_review_sessions(
    db_path: Path,
    *,
    head_sha: str,
    repo: str = "oahcom/aimba-release-train",
    pr_number: int = 373,
    worker_sid: str = "11111111-1111-4111-8111-111111111111",
    rev1_sid: str = "22222222-2222-4222-8222-222222222222",
    rev2_sid: str = "33333333-3333-4333-8333-333333333333",
    use_inline_fallback: bool = True,
) -> dict[str, str]:
    con = _init_so_mcp_db(db_path)
    p1 = f"Review PR #{pr_number} in {repo} at {head_sha} (round 1)"
    p2 = f"Review PR #{pr_number} in {repo} at {head_sha} (round 2)"
    r1 = f"Round 1 audit complete for PR #{pr_number} ({head_sha}).\nVerdict: APPROVE"
    r2 = f"Round 2 audit complete for PR #{pr_number} ({head_sha}).\nVerdict: APPROVE"
    r1_sha = ledger.sha256_text(r1)
    r2_sha = ledger.sha256_text(r2)
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?)",
        ("w-1", worker_sid, "session.send", "succeeded", json.dumps({"prompt": "work"}), json.dumps({"ok": True})),
    )
    for idx, (sid, prompt, reply, r_sha) in enumerate(((rev1_sid, p1, r1, r1_sha), (rev2_sid, p2, r2, r2_sha)), start=1):
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?)",
            (f"c-{idx}", sid, "session.create", "succeeded", json.dumps({}), json.dumps({})),
        )
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?)",
            (
                f"s-{idx}",
                sid,
                "session.send",
                "succeeded",
                json.dumps({"prompt": prompt}),
                json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": r_sha}),
            ),
        )
        if not use_inline_fallback:
            con.execute(
                "INSERT INTO chatgpt_conversation_snapshots VALUES (?,?)",
                (sid, json.dumps([{"role": "assistant", "content": reply}])),
            )
    con.commit()
    con.close()
    ev: dict[str, str] = {
        "repo": repo,
        "pr_number": str(pr_number),
        "head_sha": head_sha,
        "worker_session": worker_sid,
        "reviewer_1": rev1_sid,
        "reviewer_2": rev2_sid,
        "reviewer_1_prompt_sha256": ledger.sha256_text(p1),
        "reviewer_1_reply_sha256": r1_sha,
        "reviewer_2_prompt_sha256": ledger.sha256_text(p2),
        "reviewer_2_reply_sha256": r2_sha,
        "verdict": "APPROVE_2X",
    }
    if use_inline_fallback:
        ev["reviewer_1_reply"] = r1
        ev["reviewer_2_reply"] = r2
    return ev


class TestS01ReleaseProtectionDedupAndTtlCache(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        turbo_helpers._clear_release_protection_cache()

    def tearDown(self) -> None:
        turbo_helpers._clear_release_protection_cache()
        self._td.cleanup()

    def test_a_owner_gate_bg_run_main_sync_false_skips_protection_and_rollover(self) -> None:
        owner_calls: list[str] = []
        with mock.patch.object(turbo_helpers, "_reconcile_active_release_protection") as mock_rec, \
             mock.patch.object(turbo_helpers, "_retarget_rollover_prs_if_needed") as mock_rr, \
             contextlib.redirect_stdout(io.StringIO()):
            summary = turbo_helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                active_release_branch="release/2026-12-17",
                owner_gate_fn=lambda **kw: owner_calls.append(kw["active_release_branch"]) or [],
            )
        self.assertEqual(owner_calls, ["release/2026-12-17"])
        self.assertIsNone(summary["release_protection"])
        self.assertIsNone(summary["rollover_retarget"])
        mock_rec.assert_not_called()
        mock_rr.assert_not_called()

        # Explicit run_release_protection=True overrides run_main_sync=False.
        with mock.patch.object(
            turbo_helpers,
            "_reconcile_active_release_protection",
            return_value={"branch": "release/2026-12-17", "status": "reconciled"},
        ) as mock_rec_explicit, \
             contextlib.redirect_stdout(io.StringIO()):
            summary_explicit = turbo_helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                run_release_protection=True,
                active_release_branch="release/2026-12-17",
                owner_gate_fn=lambda **_kw: [],
            )
        mock_rec_explicit.assert_called_once()
        self.assertEqual(summary_explicit["release_protection"]["status"], "reconciled")

        # Explicit run_release_protection=False skips even when run_main_sync=True.
        with mock.patch.object(turbo_helpers, "_reconcile_active_release_protection") as mock_rec_off, \
             contextlib.redirect_stdout(io.StringIO()):
            summary_off = turbo_helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=True,
                run_owner_gate=False,
                run_release_protection=False,
                active_release_branch="release/2026-12-17",
                main_sync_fn=lambda **_kw: type("R", (), {"action": "in_sync", "pr_number": None})(),
            )
        mock_rec_off.assert_not_called()
        self.assertIsNone(summary_off["release_protection"])

    def test_b_ttl_cache_skips_redundant_put_and_refreshes_after_expiry(self) -> None:
        clock = [1000.0]
        with mock.patch.dict(os.environ, {turbo_helpers.RELEASE_PROTECTION_TTL_ENV: "300"}, clear=False), \
             mock.patch.object(turbo_helpers.time, "monotonic", side_effect=lambda: clock[0]), \
             mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put, \
             contextlib.redirect_stdout(io.StringIO()):
            r1 = turbo_helpers._reconcile_active_release_protection(
                "Oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp,
            )
            clock[0] = 1120.0
            r2 = turbo_helpers._reconcile_active_release_protection(
                "oahcom/aimemorybrainarchitecture", "release/2026-12-17", self.tmp,
            )
            self.assertEqual(r1["status"], "reconciled")
            self.assertFalse(r1.get("cached", False))
            self.assertEqual(r2["status"], "reconciled")
            self.assertTrue(r2.get("cached"))
            self.assertEqual(mock_put.call_count, 1)

            # Mutating returned dict does not corrupt cache entry.
            r2["status"] = "mutated"
            r2_again = turbo_helpers._reconcile_active_release_protection(
                "oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp,
            )
            self.assertEqual(r2_again["status"], "reconciled")
            self.assertEqual(mock_put.call_count, 1)

            # After TTL expiry, reconciles again.
            clock[0] = 1301.0
            r3 = turbo_helpers._reconcile_active_release_protection(
                "oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp,
            )
            self.assertEqual(r3["status"], "reconciled")
            self.assertFalse(r3.get("cached", False))
            self.assertEqual(mock_put.call_count, 2)

    def test_c_failed_and_dry_run_and_missing_reconcile_never_cached(self) -> None:
        with mock.patch.dict(os.environ, {turbo_helpers.RELEASE_PROTECTION_TTL_ENV: "300"}, clear=False), \
             mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(
                 GitHubCLI,
                 "reconcile_integration_release_protection",
                 side_effect=[RuntimeError("HTTP 502"), None],
             ) as mock_put, \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            r_dry = turbo_helpers._reconcile_active_release_protection(
                "oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp, dry_run=True,
            )
            self.assertEqual(r_dry["status"], "dry_run")
            r_err = turbo_helpers._reconcile_active_release_protection(
                "oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp,
            )
            self.assertEqual(r_err["status"], "error")
            r_ok = turbo_helpers._reconcile_active_release_protection(
                "oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp,
            )
            self.assertEqual(r_ok["status"], "reconciled")
            self.assertEqual(mock_put.call_count, 2)

    def test_d_ttl_zero_disables_cache_and_env_clamping(self) -> None:
        with mock.patch.dict(os.environ, {turbo_helpers.RELEASE_PROTECTION_TTL_ENV: "0"}, clear=False), \
             mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put, \
             contextlib.redirect_stdout(io.StringIO()):
            turbo_helpers._reconcile_active_release_protection(
                "oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp,
            )
            turbo_helpers._reconcile_active_release_protection(
                "oahcom/AiMemoryBrainArchitecture", "release/2026-12-17", self.tmp,
            )
        self.assertEqual(mock_put.call_count, 2)

        with mock.patch.dict(os.environ, {turbo_helpers.RELEASE_PROTECTION_TTL_ENV: "999999"}, clear=False):
            self.assertEqual(turbo_helpers._resolve_release_protection_ttl_seconds(), 3600.0)
        with mock.patch.dict(os.environ, {turbo_helpers.RELEASE_PROTECTION_TTL_ENV: "-5"}, clear=False):
            self.assertEqual(turbo_helpers._resolve_release_protection_ttl_seconds(), 0.0)


class TestS02ReceiptVerifyFailClosedLruCache(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        ledger._clear_receipt_verify_cache()

    def tearDown(self) -> None:
        ledger._clear_receipt_verify_cache()
        self._td.cleanup()

    def test_a_repeated_verify_hits_cache_opens_sqlite_once_and_warns_once(self) -> None:
        head = "a" * 40
        db = self.tmp / "work-items.sqlite3"
        ev = _seed_review_sessions(db, head_sha=head, use_inline_fallback=True)
        real_open = ledger.open_readonly_sqlite
        open_calls = 0

        def _counting_open(path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
            nonlocal open_calls
            open_calls += 1
            return real_open(path, timeout=timeout)

        err_buf = io.StringIO()
        with mock.patch.object(ledger, "open_readonly_sqlite", side_effect=_counting_open), \
             contextlib.redirect_stderr(err_buf):
            ok1, r1 = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            ok2, r2 = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            ok3, r3 = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])

        self.assertTrue(ok1, r1)
        self.assertTrue(ok2, r2)
        self.assertTrue(ok3, r3)
        self.assertEqual(open_calls, 1)
        warn_lines = [ln for ln in err_buf.getvalue().splitlines() if "fallback=inline_evidence" in ln]
        self.assertEqual(len(warn_lines), 2, "only 1st call (2 reviewers) should emit fallback warnings")

    def test_b_db_or_wal_mutation_immediately_invalidates_cache(self) -> None:
        head = "b" * 40
        db = self.tmp / "work-items.sqlite3"
        ev = _seed_review_sessions(db, head_sha=head, use_inline_fallback=True)
        real_open = ledger.open_readonly_sqlite
        open_calls = 0

        def _counting_open(path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
            nonlocal open_calls
            open_calls += 1
            return real_open(path, timeout=timeout)

        with mock.patch.object(ledger, "open_readonly_sqlite", side_effect=_counting_open), \
             contextlib.redirect_stderr(io.StringIO()):
            ok1, _ = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            self.assertTrue(ok1)
            self.assertEqual(open_calls, 1)

            # Touch/append -wal file -> must miss cache and re-open SQLite.
            wal_path = Path(f"{db}-wal")
            wal_path.write_bytes(b"1")
            ok2, _ = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            self.assertTrue(ok2)
            self.assertEqual(open_calls, 2)
            wal_path.unlink()

            # Mutate SQLite DB (delete reviewer_1 record) -> must miss cache and FAIL closed!
            con = sqlite3.connect(str(db))
            con.execute("DELETE FROM chatgpt_jobs WHERE conversation_id = ?", (ev["reviewer_1"],))
            con.commit()
            con.close()

            ok3, reason3 = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            self.assertFalse(ok3)
            self.assertIn("lacks cold-start session.create", reason3)
            self.assertEqual(open_calls, 3)

    def test_c_failed_verification_is_never_cached(self) -> None:
        head = "c" * 40
        db = self.tmp / "work-items.sqlite3"
        ev = _seed_review_sessions(db, head_sha=head, use_inline_fallback=True)
        bad_ev = dict(ev, reviewer_1_reply="Tampered reply\nVerdict: APPROVE")
        real_open = ledger.open_readonly_sqlite
        open_calls = 0

        def _counting_open(path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
            nonlocal open_calls
            open_calls += 1
            return real_open(path, timeout=timeout)

        with mock.patch.object(ledger, "open_readonly_sqlite", side_effect=_counting_open), \
             contextlib.redirect_stderr(io.StringIO()):
            ok1, _ = ledger.verify_review_sessions_with_providers(bad_ev, head, db_path=db, repo=ev["repo"])
            ok2, _ = ledger.verify_review_sessions_with_providers(bad_ev, head, db_path=db, repo=ev["repo"])
        self.assertFalse(ok1)
        self.assertFalse(ok2)
        self.assertEqual(open_calls, 2)

    def test_d_cache_max_zero_disables_cache_and_lru_evicts(self) -> None:
        head = "d" * 40
        db = self.tmp / "work-items.sqlite3"
        ev = _seed_review_sessions(db, head_sha=head, use_inline_fallback=True)
        real_open = ledger.open_readonly_sqlite
        open_calls = 0

        def _counting_open(path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
            nonlocal open_calls
            open_calls += 1
            return real_open(path, timeout=timeout)

        with mock.patch.dict(os.environ, {ledger.RECEIPT_VERIFY_CACHE_MAX_ENV: "0"}, clear=False), \
             mock.patch.object(ledger, "open_readonly_sqlite", side_effect=_counting_open), \
             contextlib.redirect_stderr(io.StringIO()):
            ok1, _ = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            ok2, _ = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
        self.assertTrue(ok1)
        self.assertTrue(ok2)
        self.assertEqual(open_calls, 2)

        # Bounded LRU eviction with max=1
        ledger._clear_receipt_verify_cache()
        head2 = "e" * 40
        db2 = self.tmp / "work-items-2.sqlite3"
        ev2 = _seed_review_sessions(db2, head_sha=head2, use_inline_fallback=True)
        open_calls = 0
        with mock.patch.dict(os.environ, {ledger.RECEIPT_VERIFY_CACHE_MAX_ENV: "1"}, clear=False), \
             mock.patch.object(ledger, "open_readonly_sqlite", side_effect=_counting_open), \
             contextlib.redirect_stderr(io.StringIO()):
            ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            ledger.verify_review_sessions_with_providers(ev2, head2, db_path=db2, repo=ev2["repo"])
            # ev was evicted by ev2
            ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
        self.assertEqual(open_calls, 3)

    def test_e_custom_callbacks_bypass_cache(self) -> None:
        head = "f" * 40
        db = self.tmp / "work-items.sqlite3"
        ev = _seed_review_sessions(db, head_sha=head, use_inline_fallback=True)
        verdict_calls = 0

        def _custom_verdict(_text: str) -> tuple[bool, str]:
            nonlocal verdict_calls
            verdict_calls += 1
            return True, "ok"

        with contextlib.redirect_stderr(io.StringIO()):
            # Prime cache with default callbacks first.
            ok_def, _ = ledger.verify_review_sessions_with_providers(ev, head, db_path=db, repo=ev["repo"])
            self.assertTrue(ok_def)
            # Custom strict_verdict_fn must bypass cache on every call.
            ok1, _ = ledger.verify_review_sessions_with_providers(
                ev, head, db_path=db, repo=ev["repo"], strict_verdict_fn=_custom_verdict,
            )
            ok2, _ = ledger.verify_review_sessions_with_providers(
                ev, head, db_path=db, repo=ev["repo"], strict_verdict_fn=_custom_verdict,
            )
        self.assertTrue(ok1)
        self.assertTrue(ok2)
        self.assertEqual(verdict_calls, 4)

    def test_f_gemini_pr_receipt_and_owner_session_cache_isolation(self) -> None:
        head = "1" * 40
        db = self.tmp / "session.sqlite3"
        db.write_bytes(b"")
        key_file = self.tmp / "hmac.key"
        key_file.write_bytes(b"0123456789abcdef0123456789abcdef")
        os.chmod(key_file, 0o600)
        prompt = f"Review PR #400 in oahcom/aimba-release-train at {head}"
        reply = "All checks passed.\nVerdict: APPROVE"
        rec = ledger.record_gemini_pr_review_receipt(
            session_db=db,
            review_id="44444444-4444-4444-8444-444444444444",
            repo="oahcom/aimba-release-train",
            pr_number=400,
            head_sha=head,
            reviewer_slot="reviewer_1",
            prompt=prompt,
            reply=reply,
            hmac_key_file=key_file,
        )
        real_open = ledger.open_readonly_sqlite
        open_calls = 0

        def _counting_open(path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
            nonlocal open_calls
            open_calls += 1
            return real_open(path, timeout=timeout)

        with mock.patch.object(ledger, "open_readonly_sqlite", side_effect=_counting_open):
            d1, r1 = ledger.verify_gemini_pr_review_receipt(
                db_path=db, role="reviewer_1", sid=rec["review_id"], head_sha=head,
                pr_number=400, repo="oahcom/aimba-release-train",
                expected_prompt_sha256=rec["prompt_sha256"], expected_reply_sha256=rec["reply_sha256"],
                inline_reply=reply, hmac_key_file=key_file,
            )
            self.assertIsNotNone(d1, r1)
            assert d1 is not None
            d1["reply"] = "MUTATED_BY_CALLER"
            d2, r2 = ledger.verify_gemini_pr_review_receipt(
                db_path=db, role="reviewer_1", sid=rec["review_id"], head_sha=head,
                pr_number=400, repo="oahcom/aimba-release-train",
                expected_prompt_sha256=rec["prompt_sha256"], expected_reply_sha256=rec["reply_sha256"],
                inline_reply=reply, hmac_key_file=key_file,
            )
            self.assertIsNotNone(d2, r2)
            assert d2 is not None
            self.assertEqual(d2["reply"], reply, "cached dict must be shallow-copied")
            self.assertEqual(open_calls, 1)

            # Custom prompt_binding_fn bypasses cache.
            binding_calls = 0
            def _custom_binding(*_a, **_kw) -> tuple[bool, str]:
                nonlocal binding_calls
                binding_calls += 1
                return True, "ok"

            d3, r3 = ledger.verify_gemini_pr_review_receipt(
                db_path=db, role="reviewer_1", sid=rec["review_id"], head_sha=head,
                pr_number=400, repo="oahcom/aimba-release-train",
                expected_prompt_sha256=rec["prompt_sha256"], expected_reply_sha256=rec["reply_sha256"],
                inline_reply=reply, hmac_key_file=key_file, prompt_binding_fn=_custom_binding,
            )
            self.assertIsNotNone(d3, r3)
            self.assertEqual(binding_calls, 1)
            self.assertEqual(open_calls, 2)

        # Owner session SQLite verification cache hit
        owner_db = self.tmp / "owner.sqlite3"
        owner_sid = "55555555-5555-4555-8555-555555555555"
        rel_sha = "2" * 40
        owner_prompt = f"Role: Owner A\nrelease_sha: {rel_sha}\nPlease review."
        owner_reply = (
            f"AIMBA_RELEASE_APPROVAL:\n"
            f"owner: A\n"
            f"release_sha: {rel_sha}\n"
            f"session_id: {owner_sid}\n"
            f"verdict: APPROVE\n"
            f"rejected_prs: []\n"
            f"summary: all checks verified\n"
        )
        con = _init_so_mcp_db(owner_db)
        con.execute("INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?)", ("oc", owner_sid, "session.create", "succeeded", "{}", "{}"))
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?)",
            (
                "os",
                owner_sid,
                "session.send",
                "succeeded",
                json.dumps({"prompt": owner_prompt}),
                json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": ledger.sha256_text(owner_reply)}),
            ),
        )
        con.execute(
            "INSERT INTO chatgpt_conversation_snapshots VALUES (?,?)",
            (owner_sid, json.dumps([{"role": "assistant", "content": owner_reply}])),
        )
        con.commit()
        con.close()
        approval, parse_err = ov.parse_owner_approval(
            owner_reply, expected_owner="A", expected_sha=rel_sha, expected_session_id=owner_sid,
            require_expected_session_id=True, require_eleven_questions=False,
        )
        self.assertIsNotNone(approval, parse_err)
        assert approval is not None
        open_calls = 0
        with mock.patch.object(ledger, "open_readonly_sqlite", side_effect=_counting_open):
            ok_o1, err_o1 = ledger.verify_owner_session_in_sqlite(
                owner_db, owner_sid, rel_sha, expected_owner="A", expected_approval=approval,
            )
            ok_o2, err_o2 = ledger.verify_owner_session_in_sqlite(
                owner_db, owner_sid, rel_sha, expected_owner="A", expected_approval=approval,
            )
        self.assertTrue(ok_o1, err_o1)
        self.assertTrue(ok_o2, err_o2)
        self.assertEqual(open_calls, 1)


if __name__ == "__main__":
    unittest.main()
