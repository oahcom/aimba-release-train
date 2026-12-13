"""Unit & Fail-Closed security tests for simplified exact-SHA Owner state reuse & Dual-DB Verdict Guard."""
from __future__ import annotations

import hashlib
import inspect
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import scripts.ci.release_approval as ra
import scripts.ci.release_train_drift_gate as rtdg
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_evidence_schema as rtes
import scripts.ci.release_train_gemini_receipts as rtgr
import scripts.ci.release_train_owner_dispatch as rtod
import scripts.ci.release_train_owner_gate as rtog
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_state as rtos
from scripts.ci.release_train_selection import CandidatePR


def _make_prompt(owner: str, sha: str, branch: str, extra: str = "") -> str:
    return (
        f"- Role: Owner {owner}\n- owner: {owner}\n"
        f"- Candidate Branch: `{branch}`\n"
        f"- Target Release SHA: `{sha}`\n"
        f"## Changed Files (`main..{branch}`)\n"
        f"- docs/{owner.lower()}.md\n"
        f"{extra}\n"
        f"AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
    )


def _make_reply(
    owner: str,
    sha: str,
    verdict: str = "APPROVE",
    session_id: str = "NOT_AVAILABLE",
    summary: str = "Verified mod_b/a.txt boundary invariants and rollback safety without regressions.",
) -> str:
    return (
        "Reviewed independently.\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {'none' if verdict == 'APPROVE' else '101'}\n"
        f"summary: {summary}\n"
    )


class ReleaseTrainOwnerStateTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.s_old = "a" * 40
        self.s_new = "b" * 40
        self.session_db = self.root / "work-items.sqlite3"
        self.archive_dir = self.root / "chatgpt-archives"
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self._init_chatgpt_db(with_timestamps=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_chatgpt_db(self, *, with_timestamps: bool = True) -> None:
        if self.session_db.exists():
            self.session_db.unlink()
        con = sqlite3.connect(str(self.session_db))
        if with_timestamps:
            con.execute(
                "CREATE TABLE chatgpt_jobs ("
                "conversation_id TEXT, operation TEXT, status TEXT, "
                "arguments_json TEXT, result_json TEXT, created_at TEXT, completed_at TEXT)"
            )
        else:
            con.execute(
                "CREATE TABLE chatgpt_jobs ("
                "conversation_id TEXT, operation TEXT, status TEXT, "
                "arguments_json TEXT, result_json TEXT)"
            )
        con.commit()
        con.close()
        os.chmod(self.session_db, 0o600)

    def _insert_chatgpt_row(
        self,
        *,
        sid: str,
        prompt: str,
        reply: str,
        created_at: str | None = "2026-12-10T10:00:00Z",
        status: str = "succeeded",
        with_timestamps: bool = True,
    ) -> None:
        arch = self.archive_dir / f"{sid}.txt"
        arch.write_text(reply, encoding="utf-8")
        r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
        con = sqlite3.connect(str(self.session_db))
        try:
            create_args = json.dumps({"prompt": "ping"})
            create_res = json.dumps({"conversation_id": sid})
            send_args = json.dumps({"prompt": prompt})
            send_res = json.dumps({
                "conversation_id": sid,
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": r_sha,
                "archive_path": str(arch),
                "archive_sha256": r_sha,
            })
            if with_timestamps:
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                    (sid, "session.create", "succeeded", create_args, create_res, created_at, created_at),
                )
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                    (sid, "session.send", status, send_args, send_res, created_at, created_at),
                )
            else:
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?)",
                    (sid, "session.create", "succeeded", create_args, create_res),
                )
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?)",
                    (sid, "session.send", status, send_args, send_res),
                )
            con.commit()
        finally:
            con.close()

    def _insert_gemini_receipt(
        self,
        *,
        sid: str,
        prompt: str,
        reply: str,
        created_at: str = "2026-12-10T10:00:00Z",
    ) -> Path:
        r_db = rtgr.receipts_db_path_for(self.session_db)
        archives_dir = r_db.parent / rtgr.ARCHIVES_DIR_NAME
        arch_path, reply_sha, arch_size = rtgr._write_immutable_archive(archives_dir, sid, reply)
        con = rtgr._init_receipts_db(r_db)
        try:
            con.execute(
                """INSERT INTO gemini_owner_receipts
                   (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                    provider,model,mode,bridge_url,bridge_chat_id,created_at)
                   VALUES(?,?,?,?,?,?,?,'gemini','Neon','task','http://127.0.0.1:3391','c1',?)""",
                (
                    sid, prompt, hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                    reply_sha, arch_path, reply_sha, arch_size, created_at,
                ),
            )
            con.commit()
        finally:
            con.close()
        return Path(arch_path)

    def test_cross_sha_scope_reuse_and_extra_env_removed(self) -> None:
        for removed in (
            "OwnerScopeContext",
            "compute_owner_scope_context",
            "build_stage1_scope_contexts",
            "build_chief_canonical_context",
            "ensure_owner_scope_index_schema",
            "record_owner_scope_index_row",
            "ENV_SCOPE_DIFF_SHA256",
            "ENV_SCOPE_OWNER_ID",
        ):
            self.assertFalse(hasattr(rtos, removed), f"Legacy symbol {removed} must be deleted")
        self.assertNotIn("extra_env", inspect.signature(ra.dispatch_owner_eval_with_retry).parameters)
        self.assertNotIn("extra_env", inspect.signature(ra.dispatch_chatgpt_owner_eval_with_session).parameters)
        self.assertLessEqual(len(Path(rtos.__file__).read_text(encoding="utf-8").splitlines()), 400)

    def test_canonical_exact_sha_reuse_for_stage1_and_chief_never_crosses_sha(self) -> None:
        p_b_1 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        p_b_2 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-abcdef1234")
        p_b_other_sha = _make_prompt("B", self.s_new, "release-staging/split-2026-12-10-abcdef1234")
        self.assertEqual(rtos.canonical_prompt_sha256(p_b_1), rtos.canonical_prompt_sha256(p_b_2))
        self.assertNotEqual(rtos.canonical_prompt_sha256(p_b_1), rtos.canonical_prompt_sha256(p_b_other_sha))

        sid_b = "11111111-1111-4111-8111-111111111111"
        self._insert_gemini_receipt(sid=sid_b, prompt=p_b_1, reply=_make_reply("B", self.s_old))
        hit = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=self.s_old,
            expected_owner="B",
            expected_prompt=p_b_2,
            owner_prompt_matcher=rte._owner_prompt_matches,
        )
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit[0].session_id, sid_b)
        self.assertEqual(hit[1], "canonical_exact_sha")

        # Different target_sha MUST NEVER reuse
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=self.s_new,
                expected_owner="B",
                expected_prompt=p_b_other_sha,
                owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )

        # Stage 2 Chief Owner A exact-SHA restart reuse works identically
        p_a_1 = _make_prompt("A", self.s_old, "release-staging/split-2026-12-10-1111111111")
        p_a_2 = _make_prompt("A", self.s_old, "release-staging/split-2026-12-10-9999999999")
        sid_a = "22222222-2222-4222-8222-222222222222"
        self._insert_gemini_receipt(sid=sid_a, prompt=p_a_1, reply=_make_reply("A", self.s_old))
        hit_a = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=self.s_old,
            expected_owner="A",
            expected_prompt=p_a_2,
            owner_prompt_matcher=rte._owner_prompt_matches,
        )
        self.assertIsNotNone(hit_a)
        assert hit_a is not None
        self.assertEqual(hit_a[0].session_id, sid_a)

    def test_dual_db_split_brain_newer_or_concurrent_or_incomparable_reject_blocks_approve(self) -> None:
        p1 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        p2 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-2222222222")

        # Case 1: Gemini APPROVE at T1, newer ChatGPT REJECT at T2 -> BLOCKED Fail-Closed
        sid_g = "33333333-3333-4333-8333-333333333331"
        sid_c = "33333333-3333-4333-8333-333333333332"
        self._insert_gemini_receipt(sid=sid_g, prompt=p1, reply=_make_reply("B", self.s_old, "APPROVE"), created_at="2026-12-10T10:00:00Z")
        self._insert_chatgpt_row(sid=sid_c, prompt=p2, reply=_make_reply("B", self.s_old, "REJECT", session_id=sid_c), created_at="2026-12-10T10:05:00Z")
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=self.s_old, expected_owner="B",
                expected_prompt=p2, owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )

        # Case 2: ChatGPT APPROVE at T3 > T2 (strictly newer than REJECT) -> ALLOWED
        sid_c2 = "33333333-3333-4333-8333-333333333333"
        self._insert_chatgpt_row(sid=sid_c2, prompt=p2, reply=_make_reply("B", self.s_old, "APPROVE", session_id=sid_c2), created_at="2026-12-10T10:10:00Z")
        hit_newer = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db, release_sha=self.s_old, expected_owner="B",
            expected_prompt=p1, owner_prompt_matcher=rte._owner_prompt_matches,
        )
        self.assertIsNotNone(hit_newer)
        assert hit_newer is not None
        self.assertEqual(hit_newer[0].session_id, sid_c2)

        # Case 3: Concurrent Gemini REJECT at exact same timestamp T3 -> BLOCKED Fail-Closed
        sid_g_rej = "33333333-3333-4333-8333-333333333334"
        self._insert_gemini_receipt(sid=sid_g_rej, prompt=p1, reply=_make_reply("B", self.s_old, "REJECT"), created_at="2026-12-10T10:10:00Z")
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=self.s_old, expected_owner="B",
                expected_prompt=p2, owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )

        # Case 4: Missing/incomparable timestamp across DBs -> BLOCKED Fail-Closed
        self._init_chatgpt_db(with_timestamps=False)
        r_db = rtgr.receipts_db_path_for(self.session_db)
        if r_db.exists():
            r_db.unlink()
        rtgr._INITIALIZED_RECEIPTS_DBS.clear()
        self._insert_gemini_receipt(sid="44444444-4444-4444-8444-444444444441", prompt=p1, reply=_make_reply("B", self.s_old, "APPROVE"), created_at="2026-12-10T12:00:00Z")
        self._insert_chatgpt_row(sid="44444444-4444-4444-8444-444444444442", prompt=p2, reply=_make_reply("B", self.s_old, "REJECT", session_id="44444444-4444-4444-8444-444444444442"), with_timestamps=False)
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=self.s_old, expected_owner="B",
                expected_prompt=p2, owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )

    def test_poison_pill_unknown_rows_ignored_while_archive_tamper_fails_closed(self) -> None:
        p1 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        p2 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-3333333333")
        sid_ok = "55555555-5555-4555-8555-555555555551"
        sid_poison_gem = "55555555-5555-4555-8555-555555555552"
        sid_poison_gpt = "55555555-5555-4555-8555-555555555553"

        arch_ok = self._insert_gemini_receipt(sid=sid_ok, prompt=p1, reply=_make_reply("B", self.s_old, "APPROVE"), created_at="2026-12-10T10:00:00Z")
        # Newer unparseable transport-error row in receipts.sqlite3 & failed/garbage row in chatgpt_jobs
        self._insert_gemini_receipt(
            sid=sid_poison_gem, prompt=p2,
            reply="You have too many tasks running (limit: 15). Please wait for some to complete.",
            created_at="2026-12-10T10:05:00Z",
        )
        self._insert_chatgpt_row(
            sid=sid_poison_gpt, prompt=p2, reply="incomplete ui scrape without block",
            created_at="2026-12-10T10:06:00Z", status="succeeded",
        )

        # Valid APPROVE MUST still be reused (not poisoned!)
        hit = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db, release_sha=self.s_old, expected_owner="B",
            expected_prompt=p2, owner_prompt_matcher=rte._owner_prompt_matches,
        )
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit[0].session_id, sid_ok)

        # Also poison-pill safe in find_verified_gemini_owner_session_in_receipts (exact prompt)
        self._insert_gemini_receipt(
            sid="55555555-5555-4555-8555-555555555554", prompt=p1,
            reply="Rmc\nResuming your active session\nGemini \u8bf4\n",
            created_at="2026-12-10T10:07:00Z",
        )
        exact_hit = rtgr.find_verified_gemini_owner_session_in_receipts(
            self.session_db, self.s_old, expected_owner="B",
            expected_prompt_sha256=hashlib.sha256(p1.encode("utf-8")).hexdigest(),
            owner_prompt_matcher=rte._owner_prompt_matches,
        )
        self.assertIsNotNone(exact_hit)
        assert exact_hit is not None
        self.assertEqual(exact_hit.session_id, sid_ok)

        # Forbidden session skipped
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=self.s_old, expected_owner="B",
                expected_prompt=p2, owner_prompt_matcher=rte._owner_prompt_matches,
                forbidden_sessions=[sid_ok],
            )
        )

        # Tampering archive bytes MUST Fail-Closed
        arch_ok.write_text("tampered\n", encoding="utf-8")
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=self.s_old, expected_owner="B",
                expected_prompt=p2, owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )

    def test_explicit_di_controls_canonical_reuse_without_reflection(self) -> None:
        p1 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        p2 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-5555555555")
        sid_b = "66666666-6666-4666-8666-666666666661"
        self._insert_gemini_receipt(sid=sid_b, prompt=p1, reply=_make_reply("B", self.s_old, "APPROVE"))

        # With use_canonical_receipt_reuse=True -> reuses canonical receipt with zero dispatches
        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=AssertionError("should not dispatch")):
            res = rtod.dispatch_stage1_module_owners(
                owner_prompts=[("B", p2)],
                eval_argv=["fake"],
                round_num=1,
                last_good_sha=self.s_old,
                session_db=str(self.session_db),
                base_forbidden_sessions=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=lambda *_a, **_k: None,
                use_canonical_receipt_reuse=True,
                ra_mod=ra,
            )
        self.assertEqual(res[0][1].session_id, sid_b)

        # With use_canonical_receipt_reuse=False -> strictly delegates to injected finder (ignores receipts)
        dispatched: list[str] = []
        sid_fresh = "66666666-6666-4666-8666-666666666662"

        def fake_dispatch(_argv, prompt, **_kw):
            dispatched.append(prompt)
            return _make_reply("B", self.s_old, "APPROVE", session_id=sid_fresh), sid_fresh

        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch):
            res2 = rtod.dispatch_stage1_module_owners(
                owner_prompts=[("B", p2)],
                eval_argv=["fake"],
                round_num=1,
                last_good_sha=self.s_old,
                session_db=str(self.session_db),
                base_forbidden_sessions=[],
                verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                find_verified_owner_session_fn=lambda *_a, **_k: None,
                use_canonical_receipt_reuse=False,
                ra_mod=ra,
            )
        self.assertEqual(len(dispatched), 1)
        self.assertEqual(res2[0][1].session_id, sid_fresh)

    def test_chatgpt_tampered_and_deleted_reject_archives_fail_closed_over_older_gemini_approve(self) -> None:
        p1 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        p2 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-2222222222")
        sid_gem_ok = "77777777-7777-4777-8777-777777777771"
        sid_gpt_rej = "77777777-7777-4777-8777-777777777772"

        self._insert_gemini_receipt(
            sid=sid_gem_ok,
            prompt=p1,
            reply=_make_reply("B", self.s_old, "APPROVE"),
            created_at="2026-12-10T10:00:00Z",
        )
        self._insert_chatgpt_row(
            sid=sid_gpt_rej,
            prompt=p2,
            reply=_make_reply("B", self.s_old, "REJECT", session_id=sid_gpt_rej),
            created_at="2026-12-10T10:05:00Z",
        )
        gpt_arch = self.archive_dir / f"{sid_gpt_rej}.txt"
        self.assertTrue(gpt_arch.is_file())

        # Baseline: newer ChatGPT REJECT blocks older Gemini APPROVE
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=self.s_old,
                expected_owner="B",
                expected_prompt=p2,
                owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )

        # Case 1: Tampered ChatGPT REJECT archive ("archive SHA256 tampered") MUST Fail-Closed -> None
        gpt_arch.write_text("tampered chatgpt reject bytes\n", encoding="utf-8")
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=self.s_old,
                expected_owner="B",
                expected_prompt=p2,
                owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )

        # Case 2: Deleted ChatGPT REJECT archive ("archive_path missing: ...") MUST Fail-Closed -> None
        gpt_arch.unlink()
        self.assertFalse(gpt_arch.exists())
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=self.s_old,
                expected_owner="B",
                expected_prompt=p2,
                owner_prompt_matcher=rte._owner_prompt_matches,
            )
        )


if __name__ == "__main__":
    unittest.main()
