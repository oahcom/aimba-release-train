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


def _git_run(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_eq_reply(owner: str, sha: str, verdict: str = "APPROVE", session_id: str = "NOT_AVAILABLE") -> str:
    q_lines = "\n".join(
        f"- Q{i}: Verified `crates/mod_{owner.lower()}/lib.rs` diff, invariants, and rollback path for question {i}."
        for i in range(1, 12)
    )
    return f"{q_lines}\n\n{_make_reply(owner, sha, verdict=verdict, session_id=session_id)}"


class RealGitDomainScopeReuseE2ETest(unittest.TestCase):
    """Unit + real-git end-to-end tests for Stage 1 Owner domain-scope fingerprint reuse."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.session_db = self.root / "work-items.sqlite3"
        self.archive_dir = self.root / "chatgpt-archives"
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.session_db))
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "conversation_id TEXT, operation TEXT, status TEXT, "
            "arguments_json TEXT, result_json TEXT, created_at TEXT, completed_at TEXT)"
        )
        con.commit()
        con.close()
        os.chmod(self.session_db, 0o600)
        self.owners_cfg, self.base_sha = self._init_real_git_repo()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_real_git_repo(self) -> tuple[dict, str]:
        _git_run(self.repo, "init", "-b", "main")
        _git_run(self.repo, "config", "user.email", "test@example.com")
        _git_run(self.repo, "config", "user.name", "Test User")
        _git_run(self.repo, "remote", "add", "origin", "https://github.com/oahcom/AiMemoryBrainArchitecture.git")
        for rel, body in (
            ("prompts/global.md", "# Global Contract v2\nFollow strict independent review.\n"),
            ("prompts/owner_a.md", "# Owner A Chief Release Owner\nReview full repo release.\n"),
            ("prompts/owner_b.md", "# Owner B Domain Model\nReview mod_b domain invariants.\n"),
            ("prompts/owner_c.md", "# Owner C Agent Integration\nReview mod_c and agent_bridge invariants.\n"),
            ("crates/mod_b/lib.rs", "pub fn b() -> u32 { 1 }\n"),
            ("crates/mod_c/lib.rs", "pub fn c() -> u32 { 1 }\n"),
        ):
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        cfg = {
            "schema_version": 1,
            "global_contract_path": "prompts/global.md",
            "chief_owner": "A",
            "owners": {
                "A": {
                    "role": "Chief Release Owner",
                    "prompt_path": "prompts/owner_a.md",
                    "is_chief_owner": True,
                    "path_prefixes": ["prompts/"],
                },
                "B": {
                    "role": "Domain Model Architect",
                    "prompt_path": "prompts/owner_b.md",
                    "is_chief_owner": False,
                    "path_prefixes": ["crates/mod_b/"],
                },
                "C": {
                    "role": "Agent Integration Architect",
                    "prompt_path": "prompts/owner_c.md",
                    "is_chief_owner": False,
                    "path_prefixes": ["crates/mod_c/"],
                    "bilateral_path_keywords": ["agent_bridge"],
                },
            },
        }
        cfg_path = self.repo / "scripts/ci/config/release-owners.json"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", "chore: baseline")
        return cfg, _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _commit_files(self, updates: dict[str, str], msg: str) -> str:
        for rel, content in updates.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", msg)
        return _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _persist_gemini_receipt(self, *, sid: str, prompt: str, reply: str, created_at: str | None = None) -> None:
        ts = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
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
                (sid, prompt, hashlib.sha256(prompt.encode("utf-8")).hexdigest(), reply_sha, arch_path, reply_sha, arch_size, ts),
            )
            con.commit()
        finally:
            con.close()

    def _persist_chatgpt_job(self, *, sid: str, prompt: str, reply: str, created_at: str | None = None) -> None:
        ts = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        arch = self.archive_dir / f"{sid}.txt"
        arch.write_text(reply, encoding="utf-8")
        r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
        con = sqlite3.connect(str(self.session_db))
        try:
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (sid, "session.create", "succeeded", json.dumps({"prompt": "ping"}), json.dumps({"conversation_id": sid}), ts, ts),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (
                    sid,
                    "session.send",
                    "succeeded",
                    json.dumps({"prompt": prompt}),
                    json.dumps({
                        "conversation_id": sid,
                        "reply_state": "captured",
                        "receipt_durable": True,
                        "reply_sha256": r_sha,
                        "archive_path": str(arch),
                        "archive_sha256": r_sha,
                    }),
                    ts,
                    ts,
                ),
            )
            con.commit()
        finally:
            con.close()

    def _reset_dual_dbs(self) -> None:
        con = sqlite3.connect(str(self.session_db))
        try:
            con.execute("DELETE FROM chatgpt_jobs")
            con.commit()
        finally:
            con.close()
        r_db = rtgr.receipts_db_path_for(self.session_db)
        if r_db.exists():
            r_db.unlink()
        rtgr._INITIALIZED_RECEIPTS_DBS.clear()

    def _run_round(self, release_sha: str, *, staging_branch: str, pr_nums: list[int], round_num: int) -> tuple[list[str], ra.ApprovalGateDecision, str, list[str]]:
        raw_changed = _git_run(self.repo, "-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", "-z", f"{self.base_sha}..{release_sha}")
        changed_files = [p for p in raw_changed.split("\x00") if p]
        diff_summary = _git_run(self.repo, "-c", "core.quotePath=false", "diff", "--stat", f"{self.base_sha}..{release_sha}")
        impacted, chief = ra.resolve_impacted_owners(changed_files, self.owners_cfg)
        ctx = rtogc.OwnerGateRoundContext(
            tmpdir=self.repo,
            main_sha=self.base_sha,
            staging_branch=staging_branch,
            last_good_sha=release_sha,
            round_num=round_num,
            owners_cfg=self.owners_cfg,
            accepted=pr_nums,
            integrated_pr_nums=[],
            changed_files=changed_files,
            diff_summary=diff_summary,
            impacted_module_owners=impacted,
            chief_owner=chief,
            baseline_only=False,
            partial_batch=False,
            source_release_branch=None,
        )
        dispatched_owners: list[str] = []
        dispatched_prompts: list[str] = []
        counter = {"n": round_num * 100}

        def fake_dispatch(_argv, prompt: str, **_kw):
            counter["n"] += 1
            oid = next(o for o in ("A", "B", "C") if rte._owner_prompt_matches(prompt, o))
            sid = f"{counter['n']:08d}-1111-4111-8111-111111111111"
            reply = _make_eq_reply(oid, release_sha, "APPROVE", session_id=sid)
            self._persist_gemini_receipt(sid=sid, prompt=prompt, reply=reply)
            dispatched_owners.append(oid)
            dispatched_prompts.append(prompt)
            return reply, sid

        stderr_buf = io.StringIO()
        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch), redirect_stderr(stderr_buf):
            collected = rtogc.collect_cmd_owner_approvals(
                ctx,
                chatgpt_eval_cmd="fake-eval",
                session_db=str(self.session_db),
                pr_worker_sessions=[],
                approval_diagnostics=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                owner_max_workers=1,
                owner_retry_attempts=1,
                owner_retry_delay_seconds=0.0,
                fallback_eval_cmd=None,
                sleep_fn=lambda _: None,
                ra_mod=ra,
                dispatch_stage1_fn=rtod.dispatch_stage1_module_owners,
                eval_owner_fn=rtod.eval_owner_via_cmd,
                append_diag_fn=lambda diags, d: diags.append(d) if d is not None else None,
                use_canonical_receipt_reuse=True,
            )
        decision = ra.verify_all_owner_approvals(impacted, chief, collected, expected_sha=release_sha)
        return dispatched_owners, decision, stderr_buf.getvalue(), dispatched_prompts

    def test_e2e_scenario1_and_scenario2_real_git_scope_reuse_and_cross_dir_invalidation(self) -> None:
        # Round 1: touch both mod_b and mod_c -> release_sha_1
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: update mod_b and mod_c",
        )
        # Chief Owner A MUST NEVER get a domain scope fingerprint
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(self.repo, "A", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1)
        )
        fp_b_1 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "B", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1)
        fp_c_1 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1)
        self.assertIsNotNone(fp_b_1)
        self.assertIsNotNone(fp_c_1)

        dispatched_1, dec_1, _log_1, _prompts_1 = self._run_round(sha1, staging_branch="release-staging/split-2026-12-12-11111111", pr_nums=[10, 11], round_num=1)
        self.assertTrue(dec_1.approved, dec_1.reason)
        self.assertEqual(dispatched_1, ["B", "C", "A"])
        sid_c_round1 = next(ap.session_id for ap in dec_1.approvals if ap.owner == "C")

        # Scenario 1: modify ONLY mod_b (untouched mod_c & no agent_bridge keyword) -> release_sha_2
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix(mod_b): bugfix")
        fp_b_2 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "B", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        fp_c_2 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        self.assertNotEqual(fp_b_1, fp_b_2)
        self.assertEqual(fp_c_1, fp_c_2)

        dispatched_2, dec_2, log_2, prompts_2 = self._run_round(sha2, staging_branch="release-staging/split-2026-12-12-22222222", pr_nums=[10, 11, 12], round_num=2)
        self.assertTrue(dec_2.approved, dec_2.reason)
        # Owner B re-reviewed, Owner C REUSED (not dispatched!), Chief Owner A re-reviewed
        self.assertEqual(dispatched_2, ["B", "A"])
        ap_c_2 = next(ap for ap in dec_2.approvals if ap.owner == "C")
        self.assertEqual(ap_c_2.session_id, sid_c_round1)
        self.assertEqual(ap_c_2.release_sha, sha2)
        self.assertIn(f"domain_scope_fingerprint={fp_c_2[:12]}", ap_c_2.summary)
        self.assertIn("reused verified Owner C APPROVE from SQLite (domain_scope_fingerprint:", log_2)
        # Chief Owner A prompt includes transparent provenance of reused Owner C approval
        self.assertIn(f"[reused domain_scope_fingerprint={fp_c_2[:12]} from {sha1[:12]}]", prompts_2[-1])

        # Scenario 2: modify cross-directory keyword-matched file (crates/mod_b/agent_bridge_hook.rs) -> release_sha_3
        sha3 = self._commit_files(
            {"crates/mod_b/agent_bridge_hook.rs": "pub fn bridge_hook() -> bool { true }\n"},
            "feat(mod_b): add cross-domain agent_bridge hook",
        )
        fp_c_3 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha3)
        self.assertIsNotNone(fp_c_3)
        self.assertNotEqual(fp_c_2, fp_c_3)

        dispatched_3, dec_3, _log_3, _prompts_3 = self._run_round(sha3, staging_branch="release-staging/split-2026-12-12-33333333", pr_nums=[10, 11, 12, 13], round_num=3)
        self.assertTrue(dec_3.approved, dec_3.reason)
        # Owner C MUST be forced to re-review (Fail-Closed: cross-dir keyword file changed!)
        self.assertEqual(dispatched_3, ["B", "C", "A"])
        ap_c_3 = next(ap for ap in dec_3.approvals if ap.owner == "C")
        self.assertNotEqual(ap_c_3.session_id, sid_c_round1)

    def test_domain_scope_reuse_fail_closed_on_core_drift_expiry_reject_and_chief(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: round 1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: mod_b only")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        assert fp_c is not None
        p_c_1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-aaaa1111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p_c_2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-bbbb2222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        sid_ok = "91111111-1111-4111-8111-111111111111"
        now_t = time.time()
        ts_ok = datetime.fromtimestamp(now_t - 60, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        self._persist_gemini_receipt(sid=sid_ok, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_ok), created_at=ts_ok)

        # 1) Valid hit within TTL
        hit = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
            owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
            domain_scope_fingerprint=fp_c, now_ts=now_t,
        )
        self.assertIsNotNone(hit)

        # 2) Expired receipt (TTL exceeded) -> Fail-Closed None
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, domain_scope_max_age_seconds=10.0, now_ts=now_t,
            )
        )

        # 3) Core prompt spec drift (1-byte change in global contract) -> Fail-Closed None
        drifted_prompt = p_c_2.replace("Follow strict independent review.", "Follow strict independent review v3.")
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=drifted_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, now_ts=now_t,
            )
        )
        # 3b-3d) Core prompt spec tampering: Owner Baseline, Footer, and Prompt Budget Truncation Notice injection -> Fail-Closed None
        tampered_core_cases = (
            (
                "owner_baseline_tampered",
                p_c_2.replace("Review mod_c and agent_bridge invariants.", "Review mod_c and agent_bridge invariants (tampered)."),
            ),
            (
                "footer_tampered",
                p_c_2.replace("## Anti-Bias & Independent Verification", "## Anti-Bias & Independent Verification\n- Tampered footer directive."),
            ),
            (
                "truncation_notice_injected",
                p_c_2 + "\n## Prompt Budget Truncation Notice\nInjected truncation notice.\n",
            ),
        )
        for case_name, tampered_prompt in tampered_core_cases:
            with self.subTest(core_spec_tamper=case_name):
                self.assertNotEqual(tampered_prompt, p_c_2)
                self.assertIsNone(
                    rtos.find_reusable_owner_approval_in_receipts(
                        self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=tampered_prompt,
                        owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                        domain_scope_fingerprint=fp_c, now_ts=now_t,
                    )
                )

        # 4) Chief Owner A NEVER reuses across SHAs even if fingerprint is passed
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="A", expected_prompt=p_c_2,
                owner_prompt_matcher=lambda *_: True, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, chief_owner="A", now_ts=now_t,
            )
        )

        # 5) Newer REJECT on same (owner, base_sha, fp) revokes/blocks older APPROVE
        sid_rej = "92222222-2222-4222-8222-222222222222"
        ts_rej = datetime.fromtimestamp(now_t - 10, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        self._persist_gemini_receipt(sid=sid_rej, prompt=p_c_2, reply=_make_eq_reply("C", sha2, "REJECT", session_id=sid_rej), created_at=ts_rej)
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, now_ts=now_t,
            )
        )

        # 6) Git error / invalid repo -> compute_owner_domain_scope_fingerprint returns None (Fail-Closed)
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(self.root / "nonexistent", "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        )

    def test_cross_dir_git_mv_rename_invalidates_source_owner_fingerprint_even_with_folded_changed_files(self) -> None:
        # Seed a file in Owner C's directory, then rename it into Owner B's directory via `git mv`.
        sha1 = self._commit_files(
            {
                "crates/mod_c/old.py": "def legacy_handler():\n    return 'owner-c-v1'\n",
                "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n",
            },
            "feat(mod_c): add old.py and update lib.rs",
        )
        fp_c_before = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_c_before)

        _git_run(self.repo, "mv", "crates/mod_c/old.py", "crates/mod_b/moved.py")
        _git_run(self.repo, "commit", "-m", "refactor: move old.py from mod_c to mod_b")
        sha_mv = _git_run(self.repo, "rev-parse", "HEAD").lower()

        # Simulate a buggy/stale caller passing rename-folded changed_files (only destination path).
        folded_changed_files = ["crates/mod_b/moved.py", "crates/mod_c/lib.rs"]
        fp_c_with_folded = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=sha_mv,
            changed_files=folded_changed_files,
        )
        fp_c_unfolded = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_mv
        )
        self.assertIsNotNone(fp_c_with_folded)
        self.assertEqual(fp_c_with_folded, fp_c_unfolded)
        self.assertNotEqual(fp_c_before, fp_c_with_folded)

        # Also verify cross-dir move from base commit itself (where old.py existed in base_sha):
        # if caller passes ONLY destination path ["crates/mod_b/moved_from_base.rs"], it mismatches
        # the authoritative --no-renames diff and MUST Fail-Closed (None); with authoritative paths
        # (or changed_files=None), Owner C's deletion of crates/mod_c/lib.rs is captured.
        _git_run(self.repo, "mv", "crates/mod_c/lib.rs", "crates/mod_b/moved_from_base.rs")
        _git_run(self.repo, "commit", "-m", "refactor: move base mod_c/lib.rs to mod_b")
        sha_mv_base = _git_run(self.repo, "rev-parse", "HEAD").lower()
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha_mv_base,
                changed_files=["crates/mod_b/moved_from_base.rs"],
            )
        )
        fp_c_base_mv = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=sha_mv_base,
        )
        self.assertIsNotNone(fp_c_base_mv)
        self.assertNotEqual(fp_c_before, fp_c_base_mv)
        self.assertNotEqual(fp_c_unfolded, fp_c_base_mv)
        # Chief Owner A still never gets a reusable fingerprint.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "A", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_mv_base
            )
        )

    def test_owner_config_role_change_invalidates_fingerprint_fail_closed(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat(mod_c): update lib.rs",
        )
        fp_c_orig = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_c_orig)

        mutated_c_cfg = json.loads(json.dumps(self.owners_cfg))
        mutated_c_cfg["owners"]["C"]["role"] = "Owner C — Expanded Security Role"
        fp_c_mutated = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", mutated_c_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_c_mutated)
        self.assertNotEqual(fp_c_orig, fp_c_mutated)

        # Changing an unrelated owner's role does not disturb Owner C's fingerprint.
        mutated_b_cfg = json.loads(json.dumps(self.owners_cfg))
        mutated_b_cfg["owners"]["B"]["role"] = "Owner B — Updated Role"
        fp_c_other_role = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", mutated_b_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertEqual(fp_c_orig, fp_c_other_role)

        # Chief Owner A remains non-reusable even after config mutation.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "A", mutated_c_cfg, base_sha=self.base_sha, release_sha=sha1
            )
        )

    def test_compute_owner_domain_scope_fingerprint_fails_closed_on_changed_files_mismatch(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: update mod_b and mod_c",
        )
        fp_auth = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_auth)
        # Normalized matching paths succeed and match authoritative fingerprint.
        fp_norm = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=sha1,
            changed_files=["./crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
        )
        self.assertEqual(fp_norm, fp_auth)
        # Missing path -> Fail-Closed None.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha1,
                changed_files=["crates/mod_c/lib.rs"],
            )
        )
        # Extra path -> Fail-Closed None.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha1,
                changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs", "crates/mod_c/extra.rs"],
            )
        )
        # Empty path entry -> Fail-Closed None.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha1,
                changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs", ""],
            )
        )

    def test_same_db_clock_rollback_reject_still_blocks_earlier_approve(self) -> None:
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"}, "feat: mod_c")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        assert fp_c is not None
        p_c = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cccc1111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        # Direct helper checks for same-DB clock rollback and concurrent timestamps.
        ap_ok = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="a" * 36, verdict="APPROVE", rejected_prs=(), batch_block=False, summary="ok")
        ap_rej = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="b" * 36, verdict="REJECT", rejected_prs=(1,), batch_block=False, summary="no")
        # Later rowid REJECT with rolled-back (smaller) timestamp MUST block earlier APPROVE.
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 100.0, 2), ("gemini", ap_ok, 200.0, 1)))
        # Earlier rowid REJECT with equal or greater timestamp (clock rollback before APPROVE) MUST block.
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 200.0, 1), ("gemini", ap_ok, 200.0, 2)))
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 250.0, 1), ("gemini", ap_ok, 200.0, 2)))
        # Strictly earlier rowid AND strictly earlier timestamp REJECT does NOT block newer APPROVE.
        self.assertFalse(rtos._is_reject_blocking_approve(("gemini", ap_rej, 100.0, 1), ("gemini", ap_ok, 200.0, 2)))

        # End-to-end SQLite check: rowid 1 APPROVE at T=10:10Z, rowid 2 REJECT at T=10:05Z (clock rollback).
        sid_ok = "93333333-3333-4333-8333-333333333331"
        sid_rej = "93333333-3333-4333-8333-333333333332"
        self._persist_gemini_receipt(
            sid=sid_ok, prompt=p_c, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_ok),
            created_at="2026-12-12T10:10:00Z",
        )
        self._persist_gemini_receipt(
            sid=sid_rej, prompt=p_c, reply=_make_eq_reply("C", sha1, "REJECT", session_id=sid_rej),
            created_at="2026-12-12T10:05:00Z",
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha1,
                expected_owner="C",
                expected_prompt=p_c,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c,
                now_ts=datetime(2026, 12, 12, 10, 15, 0, tzinfo=timezone.utc).timestamp(),
            )
        )

    def test_cross_db_clock_rollback_reject_blocks_approve_bidirectionally(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: cross-db rollback r1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: cross-db rollback r2")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2
        )
        assert fp_c is not None
        p_c_1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cc011111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p_c_2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cc022222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        ap_ok = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="a" * 36, verdict="APPROVE", rejected_prs=(), batch_block=False, summary="ok")
        ap_rej = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="b" * 36, verdict="REJECT", rejected_prs=(1,), batch_block=False, summary="no")
        # Direct helper checks: cross-DB REJECT always blocks APPROVE Fail-Closed regardless of timestamp order.
        self.assertTrue(rtos._is_reject_blocking_approve(("chatgpt", ap_rej, 100.0, 1), ("gemini", ap_ok, 200.0, 2)))
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 100.0, 1), ("chatgpt", ap_ok, 200.0, 2)))

        now_t = datetime(2026, 12, 12, 12, 15, 0, tzinfo=timezone.utc).timestamp()

        # Direction 1: Gemini APPROVE (12:10Z) + ChatGPT REJECT (12:05Z, clock rollback) -> MUST block reuse.
        with self.subTest(direction="gemini_approve_1210_chatgpt_reject_1205"):
            self._reset_dual_dbs()
            sid_gem_ok = "97777777-7777-4777-8777-777777777701"
            sid_gpt_rej = "97777777-7777-4777-8777-777777777702"
            self._persist_gemini_receipt(
                sid=sid_gem_ok, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_gem_ok),
                created_at="2026-12-12T12:10:00Z",
            )
            self.assertIsNotNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self._persist_chatgpt_job(
                sid=sid_gpt_rej, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "REJECT", session_id=sid_gpt_rej),
                created_at="2026-12-12T12:05:00Z",
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha1, expected_owner="C", expected_prompt=p_c_1,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )

        # Direction 2: ChatGPT APPROVE (12:10Z) + Gemini REJECT (12:05Z, clock rollback) -> MUST block reuse.
        with self.subTest(direction="chatgpt_approve_1210_gemini_reject_1205"):
            self._reset_dual_dbs()
            sid_gpt_ok = "98888888-8888-4888-8888-888888888801"
            sid_gem_rej = "98888888-8888-4888-8888-888888888802"
            self._persist_chatgpt_job(
                sid=sid_gpt_ok, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_gpt_ok),
                created_at="2026-12-12T12:10:00Z",
            )
            self.assertIsNotNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self._persist_gemini_receipt(
                sid=sid_gem_rej, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "REJECT", session_id=sid_gem_rej),
                created_at="2026-12-12T12:05:00Z",
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha1, expected_owner="C", expected_prompt=p_c_1,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )

    def test_domain_scope_ttl_rejects_future_timestamp(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: round 1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: mod_b only")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2
        )
        assert fp_c is not None
        p_c_1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-dddd1111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p_c_2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-dddd2222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        now_t = 1797070000.0
        ts_future = datetime.fromtimestamp(now_t + 60.0, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        sid_fut = "94444444-4444-4444-8444-444444444441"
        self._persist_gemini_receipt(
            sid=sid_fut, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_fut), created_at=ts_future
        )
        # Future timestamp (eff_now - rec_ts < 0) MUST be rejected Fail-Closed.
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha2,
                expected_owner="C",
                expected_prompt=p_c_2,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c,
                now_ts=now_t,
            )
        )
        # Exact boundary (eff_now == rec_ts, age == 0.0) is accepted.
        hit_zero_age = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=sha2,
            expected_owner="C",
            expected_prompt=p_c_2,
            owner_prompt_matcher=rte._owner_prompt_matches,
            base_sha=self.base_sha,
            domain_scope_fingerprint=fp_c,
            now_ts=now_t + 60.0,
        )
        self.assertIsNotNone(hit_zero_age)

    def test_owners_j_and_k_prompt_matching_and_domain_scope_reuse(self) -> None:
        # Load real production scripts/ci/config/release-owners.json (not a synthetic J/K config).
        repo_root = Path(__file__).resolve().parents[2]
        prod_cfg = ra.load_release_owners()
        self.assertEqual(prod_cfg["owners"]["J"]["role"], "CI, Testing & Release Quality Architect")
        self.assertEqual(prod_cfg["owners"]["K"]["role"], "Anti-Over-Engineering & Simplicity Architect")
        self.assertTrue(prod_cfg["owners"]["K"].get("cross_cutting"))
        prod_prompt_files: dict[str, str] = {}
        for rel_prompt in (
            prod_cfg["global_contract_path"],
            prod_cfg["owners"]["J"]["prompt_path"],
            prod_cfg["owners"]["K"]["prompt_path"],
        ):
            prod_prompt_files[rel_prompt] = (repo_root / rel_prompt).read_text(encoding="utf-8")
        base_jk = self._commit_files(
            {
                **prod_prompt_files,
                "scripts/ci/sample_gate.py": "VALUE = 1\n",
                "crates/memory-domain/src/lib.rs": "pub fn mem() -> u32 { 1 }\n",
                "docs/en/01-system-architecture/overview.md": "# Overview v1\n",
            },
            "chore: add production owner J and K baseline",
        )
        sha1 = self._commit_files(
            {
                "scripts/ci/sample_gate.py": "VALUE = 2\n",
                "crates/memory-domain/src/lib.rs": "pub fn mem() -> u32 { 2 }\n",
            },
            "feat: update scripts/ci and memory-domain",
        )
        # Round 2 modifies only a .md doc (outside J's path_prefixes and K's trigger_extensions).
        sha2 = self._commit_files(
            {"docs/en/01-system-architecture/overview.md": "# Overview v2\n"},
            "docs: update architecture overview only",
        )
        changed_r1 = ["crates/memory-domain/src/lib.rs", "scripts/ci/sample_gate.py"]
        changed_r2 = [
            "crates/memory-domain/src/lib.rs",
            "docs/en/01-system-architecture/overview.md",
            "scripts/ci/sample_gate.py",
        ]
        now_t = time.time()
        ts_ok = datetime.fromtimestamp(now_t - 30.0, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

        fps_r1: dict[str, str] = {}
        for idx, oid in enumerate(("J", "K"), start=1):
            other = "K" if oid == "J" else "J"
            fp1 = rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, oid, prod_cfg, base_sha=base_jk, release_sha=sha1, changed_files=changed_r1
            )
            fp2 = rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, oid, prod_cfg, base_sha=base_jk, release_sha=sha2, changed_files=changed_r2
            )
            self.assertIsNotNone(fp1)
            self.assertEqual(fp1, fp2)
            assert fp1 is not None and fp2 is not None
            fps_r1[oid] = fp1
            p1 = ra.build_owner_review_prompt(
                self.repo, oid, prod_cfg, release_branch=f"release-staging/split-2026-12-12-ee0{idx}1111",
                release_sha=sha1, base_sha=base_jk, pr_numbers=[1], changed_files=changed_r1,
                diff_summary="", trusted_ref=base_jk, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp1,
            )
            p2 = ra.build_owner_review_prompt(
                self.repo, oid, prod_cfg, release_branch=f"release-staging/split-2026-12-12-ee0{idx}2222",
                release_sha=sha2, base_sha=base_jk, pr_numbers=[1, 2], changed_files=changed_r2,
                diff_summary="", trusted_ref=base_jk, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp2,
            )
            # Explicit regex matching in evidence, evidence_schema, and gemini_receipts.
            self.assertTrue(rte._owner_prompt_matches(p1, oid))
            self.assertFalse(rte._owner_prompt_matches(p1, other))
            self.assertFalse(rte._owner_prompt_matches(p1, "B"))
            self.assertIsNotNone(rtgr._PROMPT_APPROVAL_OWNER_RE.search(p1))
            self.assertIsNotNone(rtes._PEO_RE.search(p1))
            self.assertIsNotNone(rtes._OF_RE.match(f"Owner {oid}"))
            self.assertTrue(rtes._crbo(json.dumps({"owner": oid, "release_sha": sha1}), oid, sha1))
            self.assertFalse(rtes._crbo(json.dumps({"owner": oid, "release_sha": sha1}), other, sha1))

            sid = f"95555555-5555-4555-8555-55555555550{idx}"
            self._persist_gemini_receipt(
                sid=sid, prompt=p1, reply=_make_eq_reply(oid, sha1, "APPROVE", session_id=sid), created_at=ts_ok
            )
            hit = rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha2,
                expected_owner=oid,
                expected_prompt=p2,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=base_jk,
                domain_scope_fingerprint=fp2,
                now_ts=now_t,
            )
            self.assertIsNotNone(hit, f"Owner {oid} domain-scope approval should be reused")
            assert hit is not None
            self.assertEqual(hit[0].owner, oid)
            self.assertEqual(hit[0].session_id, sid)
            self.assertEqual(hit[0].release_sha, sha2)

        # Round 3 modifies a .rs file: cross-cutting Owner K MUST invalidate, while Owner J still reuses!
        sha3 = self._commit_files(
            {"crates/memory-domain/src/lib.rs": "pub fn mem() -> u32 { 3 }\n"},
            "fix(memory-domain): touch .rs file",
        )
        fp_j_3 = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "J", prod_cfg, base_sha=base_jk, release_sha=sha3, changed_files=changed_r2
        )
        fp_k_3 = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "K", prod_cfg, base_sha=base_jk, release_sha=sha3, changed_files=changed_r2
        )
        self.assertEqual(fp_j_3, fps_r1["J"])
        self.assertIsNotNone(fp_k_3)
        self.assertNotEqual(fp_k_3, fps_r1["K"])
        assert fp_k_3 is not None
        p_k_3 = ra.build_owner_review_prompt(
            self.repo, "K", prod_cfg, release_branch="release-staging/split-2026-12-12-ee023333",
            release_sha=sha3, base_sha=base_jk, pr_numbers=[1, 2, 3], changed_files=changed_r2,
            diff_summary="", trusted_ref=base_jk, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_k_3,
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha3,
                expected_owner="K",
                expected_prompt=p_k_3,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=base_jk,
                domain_scope_fingerprint=fp_k_3,
                now_ts=now_t,
            )
        )

    def test_orphan_paths_and_unmapped_git_mv_fallback_to_chief_owner_a_e2e(self) -> None:
        # Scenario A: unmapped orphan file in schema_version=2 must NOT raise ValueError; falls back to Chief Owner A.
        sha_orphan = self._commit_files(
            {"unmapped-dir/edge_note.txt": "orphan content v1\n"},
            "chore: add unmapped orphan file",
        )
        # Scenario B: git mv from unmapped-dir -> Owner B dir (--no-renames enumerates both orphan source & mod_b dest).
        _git_run(self.repo, "mv", "unmapped-dir/edge_note.txt", "crates/mod_b/edge_note.rs")
        _git_run(self.repo, "commit", "-m", "refactor: move unmapped file into mod_b")
        sha_mv = _git_run(self.repo, "rev-parse", "HEAD").lower()

        class _LocalGitGH:
            def _run(self, argv: list[str], cwd: str) -> str:
                return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=True).stdout

            def eject_pr(self, *_a, **_kw) -> None:
                raise AssertionError("eject_pr should not be called on valid chief fallback")

        counter = {"n": 0}

        def _run_gate_for(base_sha: str, target_sha: str, expected_owners: list[str]) -> tuple[list[str], str]:
            dispatched: list[str] = []

            def fake_dispatch(_argv, prompt: str, **_kw):
                counter["n"] += 1
                oid = next(o for o in ("A", "B", "C") if rte._owner_prompt_matches(prompt, o))
                sid = f"{counter['n']:08d}-2222-4222-8222-222222222222"
                reply = _make_eq_reply(oid, target_sha, "APPROVE", session_id=sid)
                self._persist_gemini_receipt(sid=sid, prompt=prompt, reply=reply)
                dispatched.append(oid)
                return reply, sid

            pr = CandidatePR(
                number=201, title="orphan fallback test", head_sha=target_sha,
                base_branch="main", created_at="2026-12-12T00:00:00Z",
                labels=[], checks={}, is_draft=False, comments=[],
            )
            stderr_buf = io.StringIO()
            with mock.patch.object(rtog.ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch), redirect_stderr(stderr_buf):
                _sha, _acc, decision, diags, impacted, chief = rtog.run_owner_approval_gate(
                    _LocalGitGH(),
                    "oahcom/aimba-release-train",
                    str(self.repo),
                    base_sha,
                    base_sha,
                    target_sha,
                    "release/2026-12-12",
                    "release-staging/split-2026-12-12-ff001122",
                    [],
                    [pr],
                    ["pytest"],
                    timeout_per_pr=60,
                    chatgpt_eval_cmd="fake-eval",
                    approval_issue=None,
                    session_db=str(self.session_db),
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                    find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                    owner_max_workers=1,
                    owner_retry_attempts=1,
                    owner_retry_delay_seconds=0.0,
                    sleep_fn=lambda _: None,
                )
            self.assertIsNotNone(decision)
            assert decision is not None
            self.assertTrue(decision.approved, decision.reason)
            self.assertEqual(diags, [])
            self.assertEqual(chief, "A")
            self.assertEqual(impacted, [o for o in expected_owners if o != "A"])
            return dispatched, stderr_buf.getvalue()

        dispatched_a, log_a = _run_gate_for(self.base_sha, sha_orphan, ["A"])
        self.assertEqual(dispatched_a, ["A"])
        self.assertIn("orphan_fallback", log_a)
        self.assertIn("unmapped-dir/edge_note.txt", log_a)

        dispatched_b, log_b = _run_gate_for(sha_orphan, sha_mv, ["B", "A"])
        self.assertEqual(dispatched_b, ["B", "A"])
        self.assertIn("orphan_fallback", log_b)
        self.assertIn("unmapped-dir/edge_note.txt", log_b)

    def test_fingerprint_fail_closed_on_whitespace_paths_duplicate_keys_and_unicode_error(self) -> None:
        # Real Git commit with trailing-space filename alongside normal filename MUST Fail-Closed (None).
        sha_ws = self._commit_files(
            {
                "crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n",
                "crates/mod_b/lib.rs ": "pub fn b_shadow() -> u32 { 99 }\n",
            },
            "test: add trailing whitespace colliding path",
        )
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "B", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_ws
            )
        )
        # Direct parser checks for leading/trailing whitespace & post-normalization duplicate keys.
        hdr = ":100644 100644 " + ("a" * 40) + " " + ("b" * 40) + " M"
        self.assertIsNone(rtdg._parse_git_raw_diff_z(f"{hdr}\x00crates/mod_b/lib.rs \x00"))
        self.assertIsNone(rtdg._parse_git_raw_diff_z(f"{hdr}\x00 crates/mod_b/lib.rs\x00"))
        self.assertIsNone(
            rtdg._parse_git_raw_diff_z(f"{hdr}\x00./crates/mod_b/lib.rs\x00{hdr}\x00crates/mod_b/lib.rs\x00")
        )
        # UnicodeDecodeError during git diff decoding MUST Fail-Closed (None).
        sha_ok = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"}, "feat: clean c")
        with mock.patch.object(
            rtdg.subprocess,
            "run",
            side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ):
            self.assertIsNone(
                rtdg.compute_owner_domain_scope_fingerprint(
                    self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_ok
                )
            )

    def test_domain_scope_ttl_rejects_non_finite_max_age_and_now_ts(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: ttl test r1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: ttl test r2")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2
        )
        assert fp_c is not None
        p1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-99991111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-99992222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        now_t = 1797070000.0
        ts_ok = datetime.fromtimestamp(now_t - 10.0, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        sid = "96666666-6666-4666-8666-666666666661"
        self._persist_gemini_receipt(sid=sid, prompt=p1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid), created_at=ts_ok)
        for bad_ttl in (float("inf"), float("-inf"), float("nan"), -1.0):
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db,
                    release_sha=sha2,
                    expected_owner="C",
                    expected_prompt=p2,
                    owner_prompt_matcher=rte._owner_prompt_matches,
                    base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c,
                    domain_scope_max_age_seconds=bad_ttl,
                    now_ts=now_t,
                )
            )
        for bad_now in (float("inf"), float("nan")):
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db,
                    release_sha=sha2,
                    expected_owner="C",
                    expected_prompt=p2,
                    owner_prompt_matcher=rte._owner_prompt_matches,
                    base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c,
                    now_ts=bad_now,
                )
            )

    def test_repo_none_without_origin_remote_fails_closed(self) -> None:
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 99 }\n"}, "feat: mod_c")
        _git_run(self.repo, "remote", "remove", "origin")
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
            )
        )
        # Explicit valid repo still succeeds
        self.assertIsNotNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
        )

    def test_malformed_target_repo_headers_and_cross_state_fail_closed(self) -> None:
        malformed_samples = [
            "- Target Repository : evil/repo\n",
            "- Target Repository: evil/repo\n",
            "- Target Repository: `oahcom/AiMemoryBrainArchitecture`   \n",
            "* Target Repository: `oahcom/AiMemoryBrainArchitecture`\n",
            "  - Target Repository: `oahcom/AiMemoryBrainArchitecture`\n",
            "- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n- Target Repository: `evil/repo`\n",
            "- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n- Target Repository : evil/repo\n",
        ]
        for sample in malformed_samples:
            with self.subTest(sample=sample):
                self.assertEqual(rtos._extract_target_repo(sample), (None, False))
        self.assertEqual(rtos._extract_target_repo("# no repo header here\n"), (None, True))
        self.assertEqual(
            rtos._extract_target_repo("- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n"),
            ("oahcom/aimemorybrainarchitecture", True),
        )
        # Cross-state rejection: expected_repo is None while candidate prompt has a repo
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 77 }\n"}, "feat: mod_c cross-state")
        p_with_repo = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cc011111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        canon_sha = rtos.canonical_prompt_sha256(p_with_repo)
        self.assertIsNone(
            rtos._match_prompt_for_reuse(
                p_with_repo, oid="C", release_sha=sha1, canon_sha=canon_sha,
                owner_prompt_matcher=rte._owner_prompt_matches, scope_match=None, expected_repo=None,
            )
        )

    def test_prompt_core_spec_sha256_uses_rfind_for_anchors(self) -> None:
        sha1 = "a" * 40
        base = (
            "global prefix mentioning # MODULE OWNER RELEASE GATE and ## Anti-Bias & Independent Verification\n"
            "# MODULE OWNER RELEASE GATE\n"
            f"- Candidate HEAD SHA (must match verbatim): `{sha1}`\n"
            "## Anti-Bias & Independent Verification\n"
            f"footer bound to {sha1}\n"
        )
        mutated_prefix = base.replace("global prefix", "DIFFERENT global prefix", 1)
        h1 = rtos.prompt_core_spec_sha256(base, release_sha=sha1)
        h2 = rtos.prompt_core_spec_sha256(mutated_prefix, release_sha=sha1)
        self.assertIsNotNone(h1)
        self.assertNotEqual(h1, h2)

    def test_collect_cmd_owner_approvals_reuses_single_git_diff_raw_across_owners(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 50 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 50 }\n"},
            "feat: touch B and C",
        )
        from scripts.ci import release_train_owner_gate_collectors as rtog_collectors
        from scripts.ci import release_train_owner_scope as rtos_scope
        diff_calls: list[tuple[str, str]] = []
        orig_collect = rtos_scope.collect_git_raw_diff_entries

        def spy_collect(repo_root, base_sha, release_sha):
            diff_calls.append((base_sha, release_sha))
            return orig_collect(repo_root, base_sha, release_sha)

        with mock.patch.object(rtog_collectors, "collect_git_raw_diff_entries", side_effect=spy_collect):
            dispatched, dec, _log, _prompts = self._run_round(
                sha1, staging_branch="release-staging/split-2026-12-12-99990001", pr_nums=[90, 91], round_num=1
            )
        self.assertTrue(dec.approved, dec.reason)
        self.assertEqual(dispatched, ["B", "C", "A"])
        self.assertEqual(len(diff_calls), 1)

if __name__ == "__main__":
    unittest.main()
