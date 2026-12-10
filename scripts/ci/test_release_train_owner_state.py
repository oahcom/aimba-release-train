"""Unit & Fail-Closed security tests for Owner state persistence & module-scope diff-hash reuse."""
from __future__ import annotations

import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.ci.release_approval as ra
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_gemini_receipts as rtgr
import scripts.ci.release_train_owner_dispatch as rtod
import scripts.ci.release_train_owner_state as rtos


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_prompt(owner: str, sha: str, branch: str, extra: str = "") -> str:
    return (
        f"- Role: Owner {owner}\n- owner: {owner}\n"
        f"- Candidate Branch: `{branch}`\n"
        f"- Target Release SHA: `{sha}`\n"
        f"## Changed Files (`main..{branch}`)\n"
        f"- docs/{owner.lower()}.md\n"
        f"{extra}\n"
    )


def _make_reply(owner: str, sha: str, verdict: str = "APPROVE", summary: str = "Verified mod_b/a.txt boundary invariants and rollback safety without regressions.") -> str:
    return (
        "Reviewed independently.\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        "session_id: NOT_AVAILABLE\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {'none' if verdict == 'APPROVE' else '101'}\n"
        f"summary: {summary}\n"
    )


class ReleaseTrainOwnerStateTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        _git(self.repo, "init", "-b", "main")
        (self.repo / "README.md").write_text("base\n", encoding="utf-8")
        _git(self.repo, "add", "README.md")
        _git(self.repo, "commit", "-m", "init")
        self.main_sha = _git(self.repo, "rev-parse", "HEAD")

        # Create S_old touching Owner B (mod_b/a.txt) and Owner E (mod_e/e.txt)
        _git(self.repo, "checkout", "-b", "s_old", self.main_sha)
        (self.repo / "mod_b").mkdir()
        (self.repo / "mod_e").mkdir()
        (self.repo / "mod_b" / "a.txt").write_text("b-v1\n", encoding="utf-8")
        (self.repo / "mod_e" / "e.txt").write_text("e-v1\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-m", "s_old")
        self.s_old = _git(self.repo, "rev-parse", "HEAD")

        # Create S_new on same main_sha: Owner B identical, Owner E changed (isolated PR)
        _git(self.repo, "checkout", "-b", "s_new", self.main_sha)
        (self.repo / "mod_b").mkdir(exist_ok=True)
        (self.repo / "mod_e").mkdir(exist_ok=True)
        (self.repo / "mod_b" / "a.txt").write_text("b-v1\n", encoding="utf-8")
        (self.repo / "mod_e" / "e.txt").write_text("e-v2-isolated\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-m", "s_new")
        self.s_new = _git(self.repo, "rev-parse", "HEAD")

        # Create S_b_changed on same main_sha: Owner B modified by 1 byte
        _git(self.repo, "checkout", "-b", "s_b_mod", self.main_sha)
        (self.repo / "mod_b").mkdir(exist_ok=True)
        (self.repo / "mod_e").mkdir(exist_ok=True)
        (self.repo / "mod_b" / "a.txt").write_text("b-v2\n", encoding="utf-8")
        (self.repo / "mod_e" / "e.txt").write_text("e-v1\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-m", "s_b_mod")
        self.s_b_mod = _git(self.repo, "rev-parse", "HEAD")

        self.owners_cfg = {
            "chief_owner": "A",
            "owners": {
                "A": {"name": "Chief", "path_prefixes": [], "prompt_file": "a.md"},
                "B": {"name": "ModB", "path_prefixes": ["mod_b/"], "prompt_file": "b.md"},
                "E": {"name": "ModE", "path_prefixes": ["mod_e/"], "prompt_file": "e.md"},
            },
        }
        self.session_db = self.root / "work-items.sqlite3"
        con = sqlite3.connect(str(self.session_db))
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "operation TEXT, conversation_id TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
        )
        con.commit()
        con.close()
        os.chmod(self.session_db, 0o600)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _record_gemini_receipt(
        self,
        *,
        owner: str,
        sha: str,
        prompt: str,
        verdict: str = "APPROVE",
        summary: str = "Verified mod_b/a.txt and mod_e/e.txt invariants with zero regressions.",
        scope_ctx: rtos.OwnerScopeContext | None = None,
    ) -> str:
        reply = _make_reply(owner, sha, verdict=verdict, summary=summary)
        env = {"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"}
        if scope_ctx is not None:
            env.update(scope_ctx.to_dispatch_env())
        sid, _prov, _rep = rtgr.dispatch_gemini_bridge_with_receipt(
            prompt,
            session_db=self.session_db,
            env=env,
            probe_fn=lambda u: {"url": u, "idleClients": 1, "inFlight": 0},
            send_fn=lambda u, **kw: {"ok": True, "reply": reply, "model": "Neon", "mode": "task", "chatId": "c1"},
        )
        return sid

    def test_canonical_exact_sha_reuse_across_random_staging_branch_uuid(self) -> None:
        p1 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        p2 = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-2222222222")
        self.assertEqual(rtos.canonical_prompt_sha256(p1), rtos.canonical_prompt_sha256(p2))

        sid = self._record_gemini_receipt(owner="B", sha=self.s_old, prompt=p1)
        hit = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=self.s_old,
            expected_owner="B",
            expected_prompt=p2,
            owner_prompt_matcher=rte._owner_prompt_matches,
        )
        self.assertIsNotNone(hit)
        approval, via = hit  # type: ignore[misc]
        self.assertEqual(via, "canonical_exact_sha")
        self.assertEqual(approval.session_id, sid)
        self.assertEqual(approval.verdict, "APPROVE")

        # Chief Owner A also benefits from exact-SHA canonical restart reuse
        pa1 = _make_prompt("A", self.s_old, "release-staging/split-2026-12-10-aaaaaaaaaa")
        pa2 = _make_prompt("A", self.s_old, "release-staging/split-2026-12-10-bbbbbbbbbb")
        sid_a = self._record_gemini_receipt(owner="A", sha=self.s_old, prompt=pa1)
        hit_a = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=self.s_old,
            expected_owner="A",
            expected_prompt=pa2,
            owner_prompt_matcher=rte._owner_prompt_matches,
        )
        self.assertIsNotNone(hit_a)
        self.assertEqual(hit_a[0].session_id, sid_a)  # type: ignore[index]
        self.assertEqual(hit_a[1], "canonical_exact_sha")  # type: ignore[index]

    def test_module_scope_diff_hash_reuses_untouched_owner_and_blocks_changed_or_chief(self) -> None:
        changed = ["mod_b/a.txt", "mod_e/e.txt"]
        p_b_old = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111", "PRs: #1, #2")
        p_e_old = _make_prompt("E", self.s_old, "release-staging/split-2026-12-10-1111111111", "PRs: #1, #2")
        ctx_b_old = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_old, owner_id="B",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_b_old,
        )
        ctx_e_old = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_old, owner_id="E",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_e_old,
        )
        self.assertIsNotNone(ctx_b_old)
        self.assertIsNotNone(ctx_e_old)
        sid_b = self._record_gemini_receipt(owner="B", sha=self.s_old, prompt=p_b_old, scope_ctx=ctx_b_old)
        self._record_gemini_receipt(owner="E", sha=self.s_old, prompt=p_e_old, scope_ctx=ctx_e_old)

        # Now move to S_new (PR in Owner E isolated, Owner B untouched)
        p_b_new = _make_prompt("B", self.s_new, "release-staging/split-2026-12-10-3333333333", "PRs: #1")
        p_e_new = _make_prompt("E", self.s_new, "release-staging/split-2026-12-10-3333333333", "PRs: #1")
        ctx_b_new = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_new, owner_id="B",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_b_new,
        )
        ctx_e_new = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_new, owner_id="E",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_e_new,
        )
        self.assertEqual(ctx_b_old.scope_diff_sha256, ctx_b_new.scope_diff_sha256)  # type: ignore[union-attr]
        self.assertNotEqual(ctx_e_old.scope_diff_sha256, ctx_e_new.scope_diff_sha256)  # type: ignore[union-attr]

        # Owner B reuses verified APPROVE re-bound to S_new with provenance tag
        hit_b = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=self.s_new,
            expected_owner="B",
            expected_prompt=p_b_new,
            owner_prompt_matcher=rte._owner_prompt_matches,
            scope_context=ctx_b_new,
        )
        self.assertIsNotNone(hit_b)
        ap_b, via_b = hit_b  # type: ignore[misc]
        self.assertEqual(ap_b.session_id, sid_b)
        self.assertEqual(ap_b.release_sha, self.s_new)
        self.assertEqual(ap_b.verdict, "APPROVE")
        self.assertIn("module_scope_diff:", via_b)
        self.assertIn(self.s_old[:12], ap_b.summary)

        # Owner E MUST NOT reuse because mod_e/e.txt diff changed
        hit_e = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=self.s_new,
            expected_owner="E",
            expected_prompt=p_e_new,
            owner_prompt_matcher=rte._owner_prompt_matches,
            scope_context=ctx_e_new,
        )
        self.assertIsNone(hit_e)

        # 1-byte change in Owner B invalidates Owner B's fingerprint
        ctx_b_mod = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_b_mod, owner_id="B",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=_make_prompt("B", self.s_b_mod, "b"),
        )
        self.assertNotEqual(ctx_b_old.scope_diff_sha256, ctx_b_mod.scope_diff_sha256)  # type: ignore[union-attr]

        # Stage 2 Chief Owner A NEVER uses cross-SHA module-scope reuse
        ctx_a = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_new, owner_id="A",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=_make_prompt("A", self.s_new, "b"),
        )
        self.assertIsNone(ctx_a)

    def test_fail_closed_newer_reject_blocks_older_approve_and_immutability_triggers(self) -> None:
        changed = ["mod_b/a.txt"]
        p_b_old = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        ctx_b_old = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_old, owner_id="B",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_b_old,
        )
        self._record_gemini_receipt(owner="B", sha=self.s_old, prompt=p_b_old, verdict="APPROVE", scope_ctx=ctx_b_old)
        # Newer REJECT on the exact same scope_diff_sha256
        self._record_gemini_receipt(owner="B", sha=self.s_old, prompt=p_b_old, verdict="REJECT", scope_ctx=ctx_b_old)

        p_b_new = _make_prompt("B", self.s_new, "release-staging/split-2026-12-10-9999999999")
        ctx_b_new = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_new, owner_id="B",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_b_new,
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=self.s_new,
                expected_owner="B",
                expected_prompt=p_b_new,
                owner_prompt_matcher=rte._owner_prompt_matches,
                scope_context=ctx_b_new,
            )
        )

        # Verify immutable triggers block UPDATE and DELETE on gemini_owner_scope_index
        r_db = rtgr.receipts_db_path_for(self.session_db)
        con = sqlite3.connect(str(r_db))
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                con.execute("UPDATE gemini_owner_scope_index SET verdict='APPROVE'")
            with self.assertRaises(sqlite3.DatabaseError):
                con.execute("DELETE FROM gemini_owner_scope_index")
        finally:
            con.close()

    def test_fail_closed_forbidden_session_and_tampered_archive(self) -> None:
        changed = ["mod_b/a.txt"]
        p_b = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        ctx_b = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_old, owner_id="B",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_b,
        )
        sid = self._record_gemini_receipt(owner="B", sha=self.s_old, prompt=p_b, scope_ctx=ctx_b)
        # Forbidden session must NOT be reused
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=self.s_old,
                expected_owner="B",
                expected_prompt=p_b,
                owner_prompt_matcher=rte._owner_prompt_matches,
                forbidden_sessions=[sid],
                scope_context=ctx_b,
            )
        )
        # Tampering archive bytes must Fail-Closed
        arch = rtgr.receipts_db_path_for(self.session_db).parent / "archives" / f"reply-{sid}.md"
        arch.write_text("tampered\n", encoding="utf-8")
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=self.s_old,
                expected_owner="B",
                expected_prompt=p_b,
                owner_prompt_matcher=rte._owner_prompt_matches,
                scope_context=ctx_b,
            )
        )

    def test_stage1_dispatch_reuses_untouched_owner_and_dispatches_only_affected(self) -> None:
        changed = ["mod_b/a.txt", "mod_e/e.txt"]
        p_b_old = _make_prompt("B", self.s_old, "release-staging/split-2026-12-10-1111111111")
        ctx_b_old = rtos.compute_owner_scope_context(
            self.repo, main_sha=self.main_sha, release_sha=self.s_old, owner_id="B",
            owners_cfg=self.owners_cfg, changed_files=changed, prompt=p_b_old,
        )
        sid_b = self._record_gemini_receipt(owner="B", sha=self.s_old, prompt=p_b_old, scope_ctx=ctx_b_old)

        p_b_new = _make_prompt("B", self.s_new, "release-staging/split-2026-12-10-5555555555")
        p_e_new = _make_prompt("E", self.s_new, "release-staging/split-2026-12-10-5555555555")
        scopes = rtos.build_stage1_scope_contexts(
            self.repo,
            main_sha=self.main_sha,
            release_sha=self.s_new,
            owners_cfg=self.owners_cfg,
            changed_files=changed,
            owner_prompts=[("B", p_b_new), ("E", p_e_new)],
        )

        dispatched_calls: list[tuple[str, dict[str, str] | None]] = []

        def fake_dispatch(eval_argv, prompt, **kwargs):
            extra_env = kwargs.get("extra_env")
            oid = (extra_env or {}).get(rtos.ENV_SCOPE_OWNER_ID, "?")
            dispatched_calls.append((oid, dict(extra_env or {})))
            sid = self._record_gemini_receipt(
                owner=oid, sha=self.s_new, prompt=prompt, scope_ctx=scopes.get(oid),
            )
            return _make_reply(oid, self.s_new, verdict="APPROVE", summary="Verified mod_e/e.txt isolated changes and invariants cleanly."), sid

        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch):
            res = rtod.dispatch_stage1_module_owners(
                owner_prompts=[("B", p_b_new), ("E", p_e_new)],
                eval_argv=["fake"],
                round_num=2,
                last_good_sha=self.s_new,
                session_db=str(self.session_db),
                base_forbidden_sessions=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                owner_scope_contexts=scopes,
                chief_owner="A",
                ra_mod=ra,
            )

        by_oid = {oid: ap for oid, ap, _diag in res}
        self.assertEqual(by_oid["B"].session_id, sid_b)
        self.assertEqual(by_oid["B"].release_sha, self.s_new)
        self.assertEqual([oid for oid, _ in dispatched_calls], ["E"])
        self.assertEqual(
            dispatched_calls[0][1][rtos.ENV_SCOPE_DIFF_SHA256],
            scopes["E"].scope_diff_sha256,
        )
        self.assertIsNotNone(by_oid["E"])
        self.assertEqual(by_oid["E"].verdict, "APPROVE")


if __name__ == "__main__":
    unittest.main()

