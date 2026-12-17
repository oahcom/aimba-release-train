#!/usr/bin/env python3
"""TDD regression tests for S0-1 (release protection cache/gating) and S0-2 (receipt verify cache)."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any
from unittest import mock

import scripts.ci._release_train_turbo_helpers as helpers
import scripts.ci.release_train_receipt_ledger as gr
from scripts.ci.release_train_github import GitHubCLI


def _clear_all_caches() -> None:
    for mod, fn_name in (
        (helpers, "_clear_release_protection_cache"),
        (gr, "_clear_receipt_verify_cache"),
    ):
        fn = getattr(mod, fn_name, None)
        if callable(fn):
            fn()


class TestS01ReleaseProtectionAndRollover(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        _clear_all_caches()

    def tearDown(self) -> None:
        _clear_all_caches()
        self._td.cleanup()

    def test_owner_gate_only_skips_reconcile_and_rollover_by_default(self) -> None:
        # 1) run_main_sync=False with no injected reconcile/rollover skips both (even when owner_gate_fn is None).
        with mock.patch.object(helpers, "_reconcile_active_release_protection") as mock_rec, \
             mock.patch.object(helpers, "_retarget_rollover_prs_if_needed") as mock_ret, \
             mock.patch("scripts.ci.pr_owner_gate.scan_release_prs_for_owner_gate", return_value=[]), \
             mock.patch("scripts.ci._release_train_auto_merge.resolve_default_session_verifier", return_value=None), \
             contextlib.redirect_stdout(io.StringIO()):
            summary = helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                active_release_branch="release/2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
            )
        mock_rec.assert_not_called()
        mock_ret.assert_not_called()
        self.assertFalse(summary["main_sync_blocked"])
        self.assertIsNone(summary["release_protection"])
        self.assertIsNone(summary["rollover_retarget"])

        # 2) Same when owner_gate_fn is injected and main_sync_fn is None.
        with mock.patch.object(helpers, "_reconcile_active_release_protection") as mock_rec2, \
             mock.patch.object(helpers, "_retarget_rollover_prs_if_needed") as mock_ret2, \
             contextlib.redirect_stdout(io.StringIO()):
            helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                owner_gate_fn=lambda **_kw: [],
            )
        mock_rec2.assert_not_called()
        mock_ret2.assert_not_called()

        # 3) Explicit reconcile_protection_fn and retarget_rollover_fn still run when injected (run_release_protection=None).
        called: list[str] = []
        with contextlib.redirect_stdout(io.StringIO()):
            s_inj = helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                reconcile_protection_fn=lambda _r, br, _d: (called.append(f"rec:{br}"), {"status": "reconciled"})[1],
                retarget_rollover_fn=lambda _r, br: (called.append(f"ret:{br}"), {"status": "no_rollover"})[1],
                owner_gate_fn=lambda **_kw: (called.append("gate"), [])[1],
            )
        self.assertEqual(called, ["rec:release/2026-12-17", "ret:release/2026-12-17", "gate"])
        self.assertEqual(s_inj["release_protection"], {"status": "reconciled"})

        # 4) run_release_protection=False suppresses even injected reconcile_protection_fn.
        inj_calls: list[str] = []
        with contextlib.redirect_stdout(io.StringIO()):
            s_off = helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=True,
                run_owner_gate=False,
                run_release_protection=False,
                main_sync_fn=lambda **_kw: type("R", (), {"action": "in_sync", "pr_number": None})(),
                reconcile_protection_fn=lambda _r, br, _d: (inj_calls.append(br), {"status": "reconciled"})[1],
            )
        self.assertEqual(inj_calls, [])
        self.assertIsNone(s_off["release_protection"])

        # 5) run_release_protection=True forces reconcile even when run_main_sync=False.
        with mock.patch.object(
            helpers, "_reconcile_active_release_protection", return_value={"status": "reconciled"}
        ) as mock_rec3, contextlib.redirect_stdout(io.StringIO()):
            s_on = helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                run_release_protection=True,
                owner_gate_fn=lambda **_kw: [],
            )
        mock_rec3.assert_called_once()
        self.assertEqual(s_on["release_protection"], {"status": "reconciled"})

        # 6) run_release_protection=True with neither reconcile_protection_fn nor repo_dir skips.
        with mock.patch.object(helpers, "_reconcile_active_release_protection") as mock_rec4, \
             contextlib.redirect_stdout(io.StringIO()):
            s_nodir = helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-17",
                active_release_branch="release/2026-12-17",
                repo_dir=None,
                run_main_sync=False,
                run_owner_gate=False,
                run_release_protection=True,
            )
        mock_rec4.assert_not_called()
        self.assertFalse(s_nodir["main_sync_blocked"])
        self.assertIsNone(s_nodir["release_protection"])

    def test_reconcile_ttl_cache_hit_case_insensitive_isolation_expiry_and_dry_run(self) -> None:
        self.assertTrue(callable(getattr(helpers, "_clear_release_protection_cache", None)))
        now = [1000.0]
        with mock.patch.dict(os.environ, {}, clear=False), \
             mock.patch.object(helpers.time, "monotonic", side_effect=lambda: now[0]), \
             mock.patch.object(GitHubCLI, "branch_exists", return_value=True) as mock_exists, \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]) as mock_checks, \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put:
            os.environ.pop("AIMBA_RELEASE_PROTECTION_TTL_SECONDS", None)

            out1 = io.StringIO()
            with contextlib.redirect_stdout(out1):
                r1 = helpers._reconcile_active_release_protection("oahcom/Repo", "release/2026-12-17", self.tmp)
            self.assertEqual(r1, {"branch": "release/2026-12-17", "status": "reconciled", "strict": False, "locked": False})
            self.assertIn("release_protection_reconciled", out1.getvalue())
            r1["status"] = "mutated_miss"

            # Mixed-case repo within TTL -> cache hit, no GitHub calls, no duplicate log.
            now[0] = 1150.0
            out2 = io.StringIO()
            with contextlib.redirect_stdout(out2):
                r2 = helpers._reconcile_active_release_protection("OAHCOM/REPO", "release/2026-12-17", self.tmp)
            self.assertEqual(
                r2,
                {"branch": "release/2026-12-17", "status": "reconciled", "strict": False, "locked": False, "cached": True},
            )
            self.assertEqual(out2.getvalue(), "")
            self.assertEqual(mock_exists.call_count, 1)
            self.assertEqual(mock_checks.call_count, 2)
            self.assertEqual(mock_put.call_count, 1)
            r2["locked"] = True

            # Mutating returned dict did not pollute cache.
            now[0] = 1299.5
            r3 = helpers._reconcile_active_release_protection("oahcom/repo", "release/2026-12-17", self.tmp)
            self.assertFalse(r3["locked"])
            self.assertTrue(r3["cached"])
            self.assertEqual(mock_put.call_count, 1)

            # dry_run does NOT read cache or write cache.
            r_dry_hit = helpers._reconcile_active_release_protection("oahcom/Repo", "release/2026-12-17", self.tmp, dry_run=True)
            self.assertEqual(r_dry_hit, {"branch": "release/2026-12-17", "status": "dry_run"})
            r_dry_new = helpers._reconcile_active_release_protection("oahcom/DryOnly", "release/2026-12-17", self.tmp, dry_run=True)
            self.assertEqual(r_dry_new, {"branch": "release/2026-12-17", "status": "dry_run"})
            with contextlib.redirect_stdout(io.StringIO()):
                r_after_dry = helpers._reconcile_active_release_protection("oahcom/DryOnly", "release/2026-12-17", self.tmp)
            self.assertEqual(r_after_dry["status"], "reconciled")
            self.assertNotIn("cached", r_after_dry)
            self.assertEqual(mock_put.call_count, 2)

            # TTL expired at exact 300s -> re-reconciles.
            now[0] = 1300.0
            out4 = io.StringIO()
            with contextlib.redirect_stdout(out4):
                r4 = helpers._reconcile_active_release_protection("oahcom/Repo", "release/2026-12-17", self.tmp)
            self.assertEqual(r4["status"], "reconciled")
            self.assertNotIn("cached", r4)
            self.assertIn("release_protection_reconciled", out4.getvalue())
            self.assertEqual(mock_put.call_count, 3)

            # Explicit clear invalidates immediately within TTL.
            helpers._clear_release_protection_cache()
            with contextlib.redirect_stdout(io.StringIO()):
                helpers._reconcile_active_release_protection("oahcom/Repo", "release/2026-12-17", self.tmp)
            self.assertEqual(mock_put.call_count, 4)

            # Changing required_checks within TTL invalidates and re-reconciles immediately.
            mock_checks.return_value = ["pr-gate", "new-check"]
            with contextlib.redirect_stdout(io.StringIO()):
                r_chg = helpers._reconcile_active_release_protection("oahcom/Repo", "release/2026-12-17", self.tmp)
            self.assertEqual(r_chg["status"], "reconciled")
            self.assertNotIn("cached", r_chg)
            self.assertEqual(mock_put.call_count, 5)
            mock_put.assert_called_with("release/2026-12-17", ["pr-gate", "new-check"], locked=False)

    def test_reconcile_error_and_skipped_missing_not_cached(self) -> None:
        with mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(
                 GitHubCLI, "reconcile_integration_release_protection", side_effect=[RuntimeError("HTTP 403"), None]
             ) as mock_put, \
             contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            r_err = helpers._reconcile_active_release_protection("oahcom/ErrRepo", "release/2026-12-17", self.tmp)
            r_ok = helpers._reconcile_active_release_protection("oahcom/ErrRepo", "release/2026-12-17", self.tmp)
        self.assertEqual(r_err["status"], "error")
        self.assertEqual(r_ok["status"], "reconciled")
        self.assertEqual(mock_put.call_count, 2)

        with mock.patch.object(GitHubCLI, "branch_exists", side_effect=[False, True]) as mock_exists, \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put2, \
             contextlib.redirect_stdout(io.StringIO()):
            r_miss = helpers._reconcile_active_release_protection("oahcom/MissRepo", "release/2026-12-17", self.tmp)
            r_now = helpers._reconcile_active_release_protection("oahcom/MissRepo", "release/2026-12-17", self.tmp)
        self.assertEqual(r_miss["status"], "skipped_missing")
        self.assertEqual(r_now["status"], "reconciled")
        self.assertEqual(mock_exists.call_count, 2)
        self.assertEqual(mock_put2.call_count, 1)

    def test_reconcile_ttl_env_parsing_and_clamping(self) -> None:
        now = [500.0]
        with mock.patch.object(helpers.time, "monotonic", side_effect=lambda: now[0]), \
             mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put, \
             contextlib.redirect_stdout(io.StringIO()):
            # 0 and negative disable caching.
            for raw in ("0", "-10"):
                _clear_all_caches()
                mock_put.reset_mock()
                with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": raw}, clear=False):
                    helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp)
                    helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp)
                self.assertEqual(mock_put.call_count, 2, msg=f"raw={raw}")

            # 99999 clamps to 3600.
            _clear_all_caches()
            mock_put.reset_mock()
            with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "99999"}, clear=False):
                now[0] = 100.0
                helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp)
                now[0] = 3699.0
                r_hit = helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp)
                self.assertTrue(r_hit.get("cached"))
                now[0] = 3700.0
                r_exp = helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp)
                self.assertNotIn("cached", r_exp)
            self.assertEqual(mock_put.call_count, 2)

            # Empty / invalid / non-finite fall back to 300.
            for raw in ("", "abc", "nan", "inf", "-inf"):
                _clear_all_caches()
                mock_put.reset_mock()
                with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": raw}, clear=False):
                    now[0] = 200.0
                    helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp)
                    now[0] = 499.0
                    self.assertTrue(helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp).get("cached"), msg=raw)
                    now[0] = 500.0
                    self.assertNotIn("cached", helpers._reconcile_active_release_protection("o/r", "release/2026-12-17", self.tmp), msg=raw)
                self.assertEqual(mock_put.call_count, 2, msg=f"raw={raw}")


class TestS02ReceiptVerifyCache(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        _clear_all_caches()

    def tearDown(self) -> None:
        _clear_all_caches()
        self._td.cleanup()

    def _make_chatgpt_session_db(
        self, head: str, *, use_archive: bool = True, wal_mode: bool = False, name: str = "sessions.sqlite3"
    ) -> tuple[Path, dict[str, Any], list[Path], tuple[str, str, str]]:
        db = self.root / name
        worker = "11111111-1111-4111-8111-111111111111"
        rev1 = "22222222-2222-4222-8222-222222222222"
        rev2 = "33333333-3333-4333-8333-333333333333"
        replies = (
            f"Independent review 1 for {head[:8]}.\nVerdict: APPROVE\n",
            f"Independent review 2 for {head[:8]}.\nVerdict: APPROVE\n",
        )
        digests = [hashlib.sha256(r.encode("utf-8")).hexdigest() for r in replies]
        arcs: list[Path] = []
        with closing(sqlite3.connect(str(db))) as con:
            if wal_mode:
                con.execute("PRAGMA journal_mode=WAL")
            con.execute(
                "CREATE TABLE IF NOT EXISTS chatgpt_jobs "
                "(conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
            )
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (worker,))
            for idx, (sid, digest, reply) in enumerate(zip((rev1, rev2), digests, replies), start=1):
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (sid,))
                res: dict[str, Any] = {"reply_state": "captured", "receipt_durable": True, "reply_sha256": digest}
                if use_archive:
                    arc = self.root / f"{name}-rev{idx}.txt"
                    arc.write_text(reply, encoding="utf-8")
                    res["archive_path"] = str(arc)
                    arcs.append(arc)
                prompt = f"Review PR #2847 for example/repo at commit {head}"
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                    (sid, json.dumps({"prompt": prompt}), json.dumps(res)),
                )
            con.commit()
        ev: dict[str, Any] = {
            "head_sha": head,
            "worker_session": worker,
            "reviewer_1": rev1,
            "reviewer_2": rev2,
            "reviewer_1_reply_sha256": digests[0],
            "reviewer_2_reply_sha256": digests[1],
            "pr_number": "2847",
            "repo": "example/repo",
            "verdict": "APPROVE_2X",
        }
        if not use_archive:
            ev["reviewer_1_reply"] = replies[0]
            ev["reviewer_2_reply"] = replies[1]
        return db, ev, arcs, (worker, rev1, rev2)

    def _make_gemini_pr_receipt(self, head: str, *, subdir: str = "gem") -> tuple[Path, Path, dict[str, Any], str]:
        base = self.root / subdir
        base.mkdir(parents=True, exist_ok=True)
        db = base / "session.sqlite3"
        db.write_bytes(b"")
        key_file = base / "hmac.key"
        key_bytes = b"0123456789abcdef0123456789abcdef"
        key_file.write_bytes(key_bytes)
        os.chmod(key_file, 0o600)
        sid = "44444444-4444-4444-8444-444444444444"
        prompt = f"Review PR #42 for example/repo at commit {head}"
        reply = f"Gemini review of {head[:8]} complete.\nVerdict: APPROVE\n"
        rec = gr.record_gemini_pr_review_receipt(
            session_db=db,
            review_id=sid,
            repo="example/repo",
            pr_number=42,
            head_sha=head,
            reviewer_slot="reviewer_1",
            prompt=prompt,
            reply=reply,
            hmac_key_file=key_file,
        )
        kw = dict(
            db_path=db,
            role="reviewer_1",
            sid=sid,
            head_sha=head,
            pr_number=42,
            repo="example/repo",
            expected_prompt_sha256=rec["prompt_sha256"],
            expected_reply_sha256=rec["reply_sha256"],
            inline_reply=reply,
            hmac_key_file=key_file,
        )
        return db, key_file, kw, reply

    def test_review_sessions_cache_hit_deduplicates_sqlite_open_and_inline_warning(self) -> None:
        self.assertTrue(callable(getattr(gr, "_clear_receipt_verify_cache", None)))
        head = "a" * 40
        db, ev, _, _ = self._make_chatgpt_session_db(head, use_archive=False)
        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        err1, err2 = io.StringIO(), io.StringIO()
        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            with contextlib.redirect_stderr(err1):
                ok1, r1 = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
            with contextlib.redirect_stderr(err2):
                ok2, r2 = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
        self.assertEqual((ok1, r1), (True, "ok"))
        self.assertEqual((ok2, r2), (True, "ok"))
        self.assertEqual(calls, 1)
        self.assertEqual(err1.getvalue().count("raw reply resolved via fallback=inline_evidence"), 2)
        self.assertEqual(err2.getvalue(), "")

        gr._clear_receipt_verify_cache()
        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open), \
             contextlib.redirect_stderr(io.StringIO()):
            ok3, _ = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
        self.assertTrue(ok3)
        self.assertEqual(calls, 2)

    def test_review_sessions_invalidates_on_db_wal_and_archive_changes(self) -> None:
        head = "b" * 40
        db, ev, arcs, (worker, _, _) = self._make_chatgpt_session_db(head, use_archive=True, wal_mode=True)
        orig_arc0 = arcs[0].read_text(encoding="utf-8")
        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        # Keep a WAL writer with autocheckpoint disabled so update lands in -wal without touching main DB size.
        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
            self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
            self.assertEqual(calls, 1)

            # Hold a read connection open so WAL checkpoint is blocked and changes remain in -wal.
            holder = sqlite3.connect(str(db))
            try:
                holder.execute("BEGIN")
                holder.execute("SELECT COUNT(*) FROM chatgpt_jobs").fetchone()
                with closing(sqlite3.connect(str(db))) as wcon:
                    wcon.execute("PRAGMA wal_autocheckpoint=0")
                    wcon.execute("UPDATE chatgpt_jobs SET status='failed' WHERE conversation_id=?", (worker,))
                    wcon.commit()
                wal = Path(f"{db}-wal")
                self.assertTrue(wal.is_file() and wal.stat().st_size > 0)
                ok_bad, _ = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
                self.assertFalse(ok_bad)
                self.assertEqual(calls, 2)

                with closing(sqlite3.connect(str(db))) as wcon:
                    wcon.execute("UPDATE chatgpt_jobs SET status='succeeded' WHERE conversation_id=?", (worker,))
                    wcon.commit()
                self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
                self.assertEqual(calls, 3)
            finally:
                holder.rollback()
                holder.close()

            # Re-populate cache after WAL cleanup, then tamper archive_path content.
            self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
            calls_before_arc = calls
            arcs[0].write_text(orig_arc0 + "\nTAMPERED_CONTENT\n", encoding="utf-8")
            ok_tamp, reason_tamp = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
            self.assertFalse(ok_tamp)
            self.assertIn("tampered", reason_tamp)
            self.assertEqual(calls, calls_before_arc + 1)

            # Restore archive -> succeeds and caches; then delete archive -> invalidates & fails closed.
            arcs[0].write_text(orig_arc0, encoding="utf-8")
            self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
            arcs[0].unlink()
            ok_del, reason_del = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
            self.assertFalse(ok_del)
            self.assertIn("missing", reason_del)

    def test_failed_verification_never_cached(self) -> None:
        head = "c" * 40
        db, ev, _, (worker, _, _) = self._make_chatgpt_session_db(head, use_archive=True)
        with closing(sqlite3.connect(str(db))) as con:
            con.execute("UPDATE chatgpt_jobs SET status='failed' WHERE conversation_id=?", (worker,))
            con.commit()
        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            self.assertFalse(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")[0])
            self.assertFalse(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")[0])
            self.assertEqual(calls, 2)
            with closing(sqlite3.connect(str(db))) as con:
                con.execute("UPDATE chatgpt_jobs SET status='succeeded' WHERE conversation_id=?", (worker,))
                con.commit()
            self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
            self.assertEqual(calls, 3)

    def test_cache_max_env_zero_disables_and_one_evicts_lru(self) -> None:
        head_a, head_b = "d" * 40, "e" * 40
        db_a, ev_a, _, _ = self._make_chatgpt_session_db(head_a, name="a.sqlite3")
        db_b, ev_b, _, _ = self._make_chatgpt_session_db(head_b, name="b.sqlite3")
        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            for raw in ("0", "-5"):
                _clear_all_caches()
                calls = 0
                with mock.patch.dict(os.environ, {"AIMBA_RECEIPT_VERIFY_CACHE_MAX": raw}, clear=False):
                    self.assertTrue(gr.verify_review_sessions_with_providers(ev_a, head_a, db_path=db_a, repo="example/repo")[0])
                    self.assertTrue(gr.verify_review_sessions_with_providers(ev_a, head_a, db_path=db_a, repo="example/repo")[0])
                self.assertEqual(calls, 2, msg=f"raw={raw}")

            # max=1 enforces LRU eviction.
            _clear_all_caches()
            calls = 0
            with mock.patch.dict(os.environ, {"AIMBA_RECEIPT_VERIFY_CACHE_MAX": "1"}, clear=False):
                self.assertTrue(gr.verify_review_sessions_with_providers(ev_a, head_a, db_path=db_a, repo="example/repo")[0])
                self.assertTrue(gr.verify_review_sessions_with_providers(ev_a, head_a, db_path=db_a, repo="example/repo")[0])
                self.assertEqual(calls, 1)
                self.assertTrue(gr.verify_review_sessions_with_providers(ev_b, head_b, db_path=db_b, repo="example/repo")[0])
                self.assertEqual(calls, 2)
                self.assertTrue(gr.verify_review_sessions_with_providers(ev_b, head_b, db_path=db_b, repo="example/repo")[0])
                self.assertEqual(calls, 2)
                # A was evicted by B.
                self.assertTrue(gr.verify_review_sessions_with_providers(ev_a, head_a, db_path=db_a, repo="example/repo")[0])
                self.assertEqual(calls, 3)

            # Invalid non-int / empty falls back to default (2048 -> caches both).
            for raw in ("", "abc", "1.5"):
                _clear_all_caches()
                calls = 0
                with mock.patch.dict(os.environ, {"AIMBA_RECEIPT_VERIFY_CACHE_MAX": raw}, clear=False):
                    self.assertTrue(gr.verify_review_sessions_with_providers(ev_a, head_a, db_path=db_a, repo="example/repo")[0])
                    self.assertTrue(gr.verify_review_sessions_with_providers(ev_b, head_b, db_path=db_b, repo="example/repo")[0])
                    self.assertTrue(gr.verify_review_sessions_with_providers(ev_a, head_a, db_path=db_a, repo="example/repo")[0])
                self.assertEqual(calls, 2, msg=f"raw={raw}")

    def test_custom_callbacks_bypass_cache(self) -> None:
        head = "f" * 40
        db, ev, _, _ = self._make_chatgpt_session_db(head)
        # Prime cache with default callbacks.
        self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))

        verdict_calls: list[str] = []
        ok_v, reason_v = gr.verify_review_sessions_with_providers(
            ev, head, db_path=db, repo="example/repo",
            strict_verdict_fn=lambda txt: (verdict_calls.append(txt) or False, "custom_reject"),
        )
        self.assertFalse(ok_v)
        self.assertIn("custom_reject", reason_v)
        self.assertEqual(len(verdict_calls), 1)

        extract_calls: list[str] = []
        ok_e, _ = gr.verify_review_sessions_with_providers(
            ev, head, db_path=db, repo="example/repo",
            extract_sqlite_fn=lambda *_a, **kw: (extract_calls.append(kw["role"]) or None, "custom_ext"),
        )
        self.assertFalse(ok_e)
        self.assertEqual(extract_calls, ["reviewer_1"])

        # Gemini receipt custom callbacks bypass cache too.
        _, _, gkw, _ = self._make_gemini_pr_receipt(head)
        rec0, _ = gr.verify_gemini_pr_review_receipt(**gkw)
        self.assertIsNotNone(rec0)

        gv_calls: list[str] = []
        rec_v, _ = gr.verify_gemini_pr_review_receipt(
            **gkw, strict_verdict_fn=lambda t: (gv_calls.append(t) or False, "gv_reject")
        )
        self.assertIsNone(rec_v)
        self.assertEqual(len(gv_calls), 1)

        gp_calls: list[str] = []
        rec_p, _ = gr.verify_gemini_pr_review_receipt(
            **gkw, prompt_binding_fn=lambda _p, **kw: (gp_calls.append(kw["role"]) or False, "gp_reject")
        )
        self.assertIsNone(rec_p)
        self.assertEqual(gp_calls, ["reviewer_1"])

    def test_gemini_pr_review_receipt_cache_hit_copy_and_hmac_key_invalidation(self) -> None:
        head = "1" * 40
        _, key_file, gkw, reply = self._make_gemini_pr_receipt(head)
        orig_key = key_file.read_bytes()
        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            rec1, r1 = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertEqual(r1, "ok")
            assert rec1 is not None
            rec1["reply"] = "poisoned"

            rec2, r2 = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertEqual(r2, "ok")
            assert rec2 is not None
            self.assertEqual(rec2["reply"], reply)
            self.assertEqual(calls, 1)
            rec2["session_id"] = "poisoned"

            rec3, _ = gr.verify_gemini_pr_review_receipt(**gkw)
            assert rec3 is not None
            self.assertEqual(rec3["session_id"], gkw["sid"])
            self.assertEqual(calls, 1)

            # Mutating hmac_key_file invalidates cache and fails closed.
            key_file.write_bytes(b"different-hmac-secret-key-value-999999")
            os.chmod(key_file, 0o600)
            rec_bad, reason_bad = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertIsNone(rec_bad)
            self.assertIn("hmac", reason_bad.lower())
            self.assertEqual(calls, 2)

            # Restoring key then weakening permissions also fails closed.
            key_file.write_bytes(orig_key)
            os.chmod(key_file, 0o644)
            rec_perm, reason_perm = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertIsNone(rec_perm)
            self.assertIn("permissions", reason_perm.lower())

            os.chmod(key_file, 0o600)
            rec_ok, _ = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertIsNotNone(rec_ok)

    def test_gemini_pr_review_receipt_invalidates_on_metadata_preserving_hmac_key_replacement(self) -> None:
        head = "4" * 40
        db, key_file, gkw, _ = self._make_gemini_pr_receipt(head, subdir="gem_utime")
        r_db = gr.receipts_db_path_for(db)
        orig_key = key_file.read_bytes()
        new_key = b"fedcba9876543210fedcba9876543210"
        self.assertEqual(len(new_key), len(orig_key))
        self.assertNotEqual(new_key, orig_key)
        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            rec1, r1 = gr.verify_gemini_pr_review_receipt(**gkw)
            rec2, r2 = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertIsNotNone(rec1)
            self.assertIsNotNone(rec2)
            self.assertEqual((r1, r2), ("ok", "ok"))
            self.assertEqual(calls, 1)

            # Overwrite in place preserving inode, size, mode, and (atime_ns, mtime_ns).
            st_before = os.stat(key_file)
            time.sleep(0.02)
            with open(key_file, "r+b") as f:
                f.seek(0)
                f.write(new_key)
            os.utime(key_file, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            st_after = os.stat(key_file)
            self.assertEqual(
                (st_after.st_dev, st_after.st_ino, st_after.st_size, st_after.st_mode, st_after.st_mtime_ns),
                (st_before.st_dev, st_before.st_ino, st_before.st_size, st_before.st_mode, st_before.st_mtime_ns),
            )
            rec_bad, reason_bad = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertIsNone(rec_bad)
            self.assertIn("hmac", reason_bad.lower())
            self.assertEqual(calls, 2)

        # Even when st_ctime_ns (and entire _stat_fp tuple) is identical (same-tick write),
        # _gem_fp hashes key content so the cache still misses and rejects without storing raw key bytes.
        with open(key_file, "r+b") as f:
            f.seek(0)
            f.write(orig_key)
        os.utime(key_file, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
        _clear_all_caches()
        calls = 0
        real_stat_fp = gr._stat_fp
        frozen_key_fp = real_stat_fp(key_file, follow_symlinks=False)

        def _frozen_stat_fp(path: Path, *, follow_symlinks: bool = True) -> Any:
            if path == key_file:
                return frozen_key_fp
            return real_stat_fp(path, follow_symlinks=follow_symlinks)

        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open), \
             mock.patch.object(gr, "_stat_fp", side_effect=_frozen_stat_fp):
            rec_ok, r_ok = gr.verify_gemini_pr_review_receipt(**gkw)
            rec_hit, r_hit = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertIsNotNone(rec_ok)
            self.assertIsNotNone(rec_hit)
            self.assertEqual((r_ok, r_hit), ("ok", "ok"))
            self.assertEqual(calls, 1)
            fp_before = gr._gem_fp(r_db, key_file)
            self.assertIsNotNone(fp_before)
            self.assertNotIn(orig_key.decode("ascii"), repr(fp_before))

            with open(key_file, "r+b") as f:
                f.seek(0)
                f.write(new_key)
            os.utime(key_file, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            fp_after = gr._gem_fp(r_db, key_file)
            self.assertIsNotNone(fp_after)
            self.assertNotEqual(fp_before, fp_after)
            self.assertNotIn(new_key.decode("ascii"), repr(fp_after))

            rec_same_tick, reason_same_tick = gr.verify_gemini_pr_review_receipt(**gkw)
            self.assertIsNone(rec_same_tick)
            self.assertIn("hmac", reason_same_tick.lower())
            self.assertEqual(calls, 2)

    def test_review_sessions_invalidates_on_utime_preserving_archive_tamper(self) -> None:
        head = "5" * 40
        db, ev, arcs, _ = self._make_chatgpt_session_db(head, use_archive=True, name="utime_arc.sqlite3")
        arc0 = arcs[0]
        orig_bytes = arc0.read_bytes()
        tampered_bytes = orig_bytes.replace(b"Independent", b"Tampered!!!", 1)
        self.assertEqual(len(tampered_bytes), len(orig_bytes))
        self.assertNotEqual(tampered_bytes, orig_bytes)
        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
            self.assertEqual(gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo"), (True, "ok"))
            self.assertEqual(calls, 1)

            st_before = os.stat(arc0)
            time.sleep(0.02)
            with open(arc0, "r+b") as f:
                f.seek(0)
                f.write(tampered_bytes)
            os.utime(arc0, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
            st_after = os.stat(arc0)
            self.assertEqual(
                (st_after.st_dev, st_after.st_ino, st_after.st_size, st_after.st_mode, st_after.st_mtime_ns),
                (st_before.st_dev, st_before.st_ino, st_before.st_size, st_before.st_mode, st_before.st_mtime_ns),
            )
            self.assertNotEqual(st_after.st_ctime_ns, st_before.st_ctime_ns)

            ok_tamp, reason_tamp = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
            self.assertFalse(ok_tamp)
            self.assertIn("tampered", reason_tamp.lower())
            self.assertEqual(calls, 2)

    def test_stat_fp_stability_slice_boundaries(self) -> None:
        # Tuple layout: (dev, ino, mtime_ns, ctime_ns, size, mode, uid, gid)
        base_db = (1, 10, 100, 200, 4096, 0o100600, 1000, 1000)
        wal_empty = (1, 11, 100, 200, 0, 0o100600, 1000, 1000)
        wal_nonempty = (1, 11, 100, 200, 4096, 0o100600, 1000, 1000)
        shm0 = (1, 12, 100, 200, 32768, 0o100600, 1000, 1000)
        shm_time_bump = (1, 12, 101, 201, 32768, 0o100600, 1000, 1000)
        shm_size_bump = (1, 12, 100, 200, 65536, 0o100600, 1000, 1000)
        self.assertTrue(gr._db_fp_stable(("/p", base_db, None, shm0), ("/p", base_db, wal_empty, shm_time_bump)))
        self.assertFalse(gr._db_fp_stable(("/p", base_db, None, shm0), ("/p", base_db, wal_nonempty, shm0)))
        self.assertFalse(gr._db_fp_stable(("/p", base_db, None, shm0), ("/p", base_db, None, shm_size_bump)))

        dir0 = (1, 20, 100, 200, 4096, 0o040700, 1000, 1000)
        dir_time_size = (1, 20, 105, 205, 8192, 0o040700, 1000, 1000)
        dir_mode_chg = (1, 20, 100, 200, 4096, 0o040755, 1000, 1000)
        self.assertTrue(gr._stable_dir_lstat(dir0, dir_time_size, True))
        self.assertFalse(gr._stable_dir_lstat(dir0, dir_time_size, False))
        self.assertFalse(gr._stable_dir_lstat(dir0, dir_mode_chg, True))

    def test_owner_session_in_sqlite_cache_hit_and_archive_invalidation(self) -> None:
        sha = "2" * 40
        sid = "55555555-5555-4555-8555-555555555555"
        prompt = f"Role: Owner B\nRelease SHA: {sha}\nAudit.\n"
        reply = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\nsession_id: {sid}\n"
            "verdict: APPROVE\nrejected_prs: none\nsummary: Verified module diff and CI evidence.\n"
        )
        arc = self.root / "owner-reply.md"
        arc.write_text(reply, encoding="utf-8")
        db = self.root / "owner.sqlite3"
        with closing(sqlite3.connect(str(db))) as con:
            con.execute(
                "CREATE TABLE chatgpt_jobs "
                "(conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
            )
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (sid,))
            res = {
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": gr.sha256_text(reply),
                "archive_path": str(arc),
            }
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                (sid, json.dumps({"prompt": prompt}), json.dumps(res)),
            )
            con.commit()

        parsed, err = gr.ra.parse_owner_approval(
            reply, expected_owner="B", expected_sha=sha, expected_session_id=sid, require_expected_session_id=True
        )
        assert parsed is not None, err

        real_open = gr.open_readonly_sqlite
        calls = 0

        def _counting_open(*a: Any, **kw: Any) -> sqlite3.Connection:
            nonlocal calls
            calls += 1
            return real_open(*a, **kw)

        with mock.patch.object(gr, "open_readonly_sqlite", side_effect=_counting_open):
            # Simulate lazy import of owner_verdict during call #1 -> call #2 must still hit cache immediately.
            import sys as _sys
            saved_mods = {k: _sys.modules.pop(k) for k in ("owner_verdict", "scripts.ci.owner_verdict") if k in _sys.modules}
            try:
                ok1, r1 = gr.verify_owner_session_in_sqlite(
                    db, sid, sha, expected_owner="B", expected_approval=parsed, expected_prompt_sha256=gr.sha256_text(prompt)
                )
                ok2, r2 = gr.verify_owner_session_in_sqlite(
                    db, sid, sha, expected_owner="B", expected_approval=parsed, expected_prompt_sha256=gr.sha256_text(prompt)
                )
                self.assertEqual((ok1, r1), (True, "ok"))
                self.assertEqual((ok2, r2), (True, "ok"))
                self.assertEqual(calls, 1)

                # Non-tuple rejected_prs (list/set) remains hashable and binds distinct values without crashing.
                for bad_rej in ([999], {999}):
                    fake_ap = type("A", (), {"owner": "B", "release_sha": sha, "session_id": sid, "verdict": "APPROVE", "rejected_prs": bad_rej})()
                    self.assertFalse(gr.verify_owner_session_in_sqlite(db, sid, sha, expected_owner="B", expected_approval=fake_ap)[0])
                calls_before_tamper = calls
                arc.write_text(reply + "\nTAMPERED\n", encoding="utf-8")
                ok3, _ = gr.verify_owner_session_in_sqlite(
                    db, sid, sha, expected_owner="B", expected_approval=parsed, expected_prompt_sha256=gr.sha256_text(prompt)
                )
                self.assertFalse(ok3)
                self.assertEqual(calls, calls_before_tamper + 1)
            finally:
                _sys.modules.update(saved_mods)

    def test_concurrent_thread_safety_both_caches(self) -> None:
        head = "3" * 40
        db, ev, _, _ = self._make_chatgpt_session_db(head, name="conc.sqlite3")
        _, _, gkw, _ = self._make_gemini_pr_receipt(head, subdir="conc_gem")
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def _worker(idx: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                for _ in range(10):
                    r_p = helpers._reconcile_active_release_protection(
                        f"oahcom/Conc{idx % 2}", "release/2026-12-17", self.root
                    )
                    assert r_p["status"] == "reconciled", r_p
                    ok_s, rs = gr.verify_review_sessions_with_providers(ev, head, db_path=db, repo="example/repo")
                    assert ok_s, rs
                    rec_g, rg = gr.verify_gemini_pr_review_receipt(**gkw)
                    assert rec_g is not None, rg
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        with mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection"), \
             contextlib.redirect_stdout(io.StringIO()):
            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15.0)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
