"""Unit tests for Fail-Closed SQLite owner approval session resume."""
from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_evidence import (
    find_verified_owner_session_in_sqlite,
    verify_owner_session_in_sqlite,
)
from release_train_owner_gate import run_owner_approval_gate
from release_train_selection import CandidatePR


def _init_db(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path))
    con.execute(
        "CREATE TABLE chatgpt_jobs ("
        "conversation_id TEXT, operation TEXT, status TEXT, "
        "arguments_json TEXT, result_json TEXT)"
    )
    con.commit()
    return con


def _make_approval_reply(
    *,
    owner: str,
    release_sha: str,
    session_id: str,
    verdict: str = "APPROVE",
    rejected_prs: str = "none",
    summary: str = "Verified module diff, invariants, and CI evidence for PR #101 with zero regressions.",
) -> str:
    return (
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {release_sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rejected_prs}\n"
        f"summary: {summary}\n"
    )


def _insert_owner_session(
    con: sqlite3.Connection,
    archive_dir: Path,
    *,
    session_id: str,
    prompt: str,
    reply_text: str,
    include_create: bool = True,
    receipt_durable: bool = True,
    reply_state: str = "captured",
    tamper_archive: bool = False,
    extra_send: bool = False,
) -> None:
    if include_create:
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')",
            (session_id,),
        )
    archive_file = archive_dir / f"{session_id}.txt"
    archive_file.write_text(reply_text, encoding="utf-8")
    r_sha = hashlib.sha256(reply_text.encode("utf-8")).hexdigest()
    if tamper_archive:
        archive_file.write_text(reply_text + "\ntampered", encoding="utf-8")
    args_json = json.dumps({"prompt": prompt})
    res_json = json.dumps(
        {
            "reply_state": reply_state,
            "receipt_durable": receipt_durable,
            "reply_sha256": r_sha,
            "archive_path": str(archive_file),
        }
    )
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
        (session_id, args_json, res_json),
    )
    if extra_send:
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
            (session_id, json.dumps({"prompt": "follow-up turn"}), res_json),
        )
    con.commit()


class TestFindVerifiedOwnerSessionInSqlite(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.db_path = self.root / "work-items.sqlite3"
        self.archive_dir = self.root / "archives"
        self.archive_dir.mkdir()
        self.sha = "a" * 40
        self.prompt_b = f"Role: Owner B\nrelease_sha: {self.sha}\nReview module B changes."
        self.prompt_b_sha = hashlib.sha256(self.prompt_b.encode("utf-8")).hexdigest()

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_hit_reuses_verified_approve(self) -> None:
        sid = "11111111-1111-4111-8111-111111111111"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=sid),
            )
        finally:
            con.close()

        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
        )
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found.owner, "B")
        self.assertEqual(found.release_sha, self.sha)
        self.assertEqual(found.session_id, sid)
        self.assertEqual(found.verdict, "APPROVE")

    def test_sha_change_auto_invalidates(self) -> None:
        sid = "11111111-1111-4111-8111-111111111112"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=sid),
            )
        finally:
            con.close()

        new_sha = "b" * 40
        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            new_sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
        )
        self.assertIsNone(found)

    def test_prompt_change_auto_invalidates(self) -> None:
        sid = "11111111-1111-4111-8111-111111111113"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=sid),
            )
        finally:
            con.close()

        altered_sha = hashlib.sha256((self.prompt_b + "\nExtra line").encode("utf-8")).hexdigest()
        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=altered_sha,
        )
        self.assertIsNone(found)

    def test_non_approve_not_reused_and_newer_reject_blocks_older_approve(self) -> None:
        old_sid = "11111111-1111-4111-8111-111111111114"
        new_sid = "11111111-1111-4111-8111-111111111115"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=old_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=old_sid, verdict="APPROVE"),
            )
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=new_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(
                    owner="B", release_sha=self.sha, session_id=new_sid, verdict="REJECT", rejected_prs="#42"
                ),
            )
        finally:
            con.close()

        # Even if the newer REJECT session is in forbidden_sessions, it must still block older APPROVE
        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
            forbidden_sessions=[new_sid.upper()],
        )
        self.assertIsNone(found)

    def test_latest_corrupt_or_tampered_attempt_fails_closed(self) -> None:
        old_sid = "11111111-1111-4111-8111-111111111116"
        bad_sid = "11111111-1111-4111-8111-111111111117"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=old_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=old_sid),
            )
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=bad_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=bad_sid),
                tamper_archive=True,
            )
        finally:
            con.close()

        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
        )
        self.assertIsNone(found)

    def test_newer_failed_outcome_unknown_attempt_blocks_older_approve(self) -> None:
        old_sid = "11111111-1111-4111-8111-111111111118"
        failed_sid = "11111111-1111-4111-8111-111111111119"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=old_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=old_sid),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'failed', ?, ?)",
                (failed_sid, json.dumps({"prompt": self.prompt_b}), json.dumps({"outcome_unknown": True})),
            )
            con.commit()
        finally:
            con.close()

        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
        )
        self.assertIsNone(found)

    def test_newer_succeeded_attempt_with_corrupt_result_json_blocks_older_approve(self) -> None:
        old_sid = "11111111-1111-4111-8111-111111111120"
        corrupt_sid = "11111111-1111-4111-8111-111111111121"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=old_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=old_sid),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                (corrupt_sid, json.dumps({"prompt": self.prompt_b}), "{corrupt-json"),
            )
            con.commit()
        finally:
            con.close()

        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
        )
        self.assertIsNone(found)

    def test_newer_attempt_with_corrupt_arguments_json_blocks_older_approve(self) -> None:
        old_sid = "11111111-1111-4111-8111-111111111122"
        corrupt_sid = "11111111-1111-4111-8111-111111111123"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=old_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=old_sid),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                (corrupt_sid, "{corrupt-args-json", "{}"),
            )
            con.commit()
        finally:
            con.close()

        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
        )
        self.assertEqual(found.session_id if found else None, old_sid)

    def test_newer_attempt_with_non_dict_arguments_json_blocks_older_approve(self) -> None:
        for idx, non_dict_args in enumerate(["[]", "123", '"scalar"', "null", None, "", b"", b"\xff"], start=1):
            with self.subTest(arguments_json=non_dict_args):
                db_path = self.root / f"non-dict-args-{idx}.sqlite3"
                old_sid = f"11111111-1111-4111-8111-11111111113{idx}"
                bad_sid = f"11111111-1111-4111-8111-11111111114{idx}"
                con = _init_db(db_path)
                try:
                    _insert_owner_session(
                        con,
                        self.archive_dir,
                        session_id=old_sid,
                        prompt=self.prompt_b,
                        reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=old_sid),
                    )
                    con.execute(
                        "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                        (bad_sid, non_dict_args, "{}"),
                    )
                    con.commit()
                finally:
                    con.close()

                found = find_verified_owner_session_in_sqlite(
                    db_path,
                    self.sha,
                    expected_owner="B",
                    expected_prompt_sha256=self.prompt_b_sha,
                )
                self.assertEqual(found.session_id if found else None, old_sid)

    def test_forbidden_session_skipped_case_insensitively(self) -> None:
        good_sid = "22222222-2222-4222-8222-222222222221"
        forbidden_sid = "22222222-2222-4222-8222-22222222222a"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=good_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=good_sid),
            )
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=forbidden_sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=forbidden_sid),
            )
        finally:
            con.close()

        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
            forbidden_sessions=[forbidden_sid.upper()],
        )
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(found.session_id, good_sid)

    def test_multiturn_session_rejected(self) -> None:
        sid = "33333333-3333-4333-8333-333333333331"
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=sid,
                prompt=self.prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.sha, session_id=sid),
                extra_send=True,
            )
        finally:
            con.close()

        found = find_verified_owner_session_in_sqlite(
            self.db_path,
            self.sha,
            expected_owner="B",
            expected_prompt_sha256=self.prompt_b_sha,
        )
        self.assertIsNone(found)

    def test_sqlite_unavailable_or_corrupt_returns_none(self) -> None:
        # Missing DB
        self.assertIsNone(
            find_verified_owner_session_in_sqlite(
                self.root / "does-not-exist.sqlite3",
                self.sha,
                expected_owner="B",
                expected_prompt_sha256=self.prompt_b_sha,
            )
        )
        # Corrupt DB file
        corrupt = self.root / "corrupt.sqlite3"
        corrupt.write_bytes(b"not a valid sqlite database")
        self.assertIsNone(
            find_verified_owner_session_in_sqlite(
                corrupt,
                self.sha,
                expected_owner="B",
                expected_prompt_sha256=self.prompt_b_sha,
            )
        )


class _DummyGH:
    def __init__(self, changed_files: list[str], diff_stat: str = " 1 file changed") -> None:
        self._changed_files = changed_files
        self._diff_stat = diff_stat
        self.ejected: list[tuple[int, str]] = []

    def _run(self, args: list[str], cwd: str | None = None) -> str:
        if "--name-only" in args:
            return "\x00".join(self._changed_files) + "\x00"
        if "--stat" in args:
            return self._diff_stat
        return ""

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected.append((pr_number, reason))


class TestRunOwnerApprovalGateResume(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = Path(self._td.name)
        self.repo_dir = self.root / "repo"
        self.repo_dir.mkdir()
        self.db_path = self.root / "work-items.sqlite3"
        self.archive_dir = self.root / "archives"
        self.archive_dir.mkdir()
        self.main_sha = "0" * 40
        self.last_good_sha = "1" * 40
        self.owners_cfg = {"chief_owner": "A", "owners": {"A": {}, "B": {}, "C": {}}}
        self.pr = CandidatePR(
            number=101,
            title="feat: test",
            head_sha="2" * 40,
            created_at="2026-12-09T00:00:00Z",
            is_draft=False,
            labels=["ready-for-release"],
            checks={},
            comments=[],
            base_branch="main",
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def _fake_prompt(self, _repo: Path, oid: str, _cfg: dict, **kwargs: object) -> str:
        prior = kwargs.get("prior_module_approvals") or []
        prior_str = ",".join(f"{ap.owner}:{ap.session_id}" for ap in prior)  # type: ignore[union-attr]
        target_repo = str(kwargs.get("repo") or "oahcom/AiMemoryBrainArchitecture")
        return (
            f"Role: Owner {oid}\n"
            f"- Target Repository: `{target_repo}`\n"
            f"release_sha: {kwargs['release_sha']}\n"
            f"branch: {kwargs['release_branch']}\n"
            f"prior: {prior_str}\n"
        )

    def test_stage1_partial_resume_and_stage2_dispatch(self) -> None:
        sid_b = "aaaaaaa1-aaaa-4aaa-8aaa-aaaaaaaaaaa1"
        sid_c = "aaaaaaa2-aaaa-4aaa-8aaa-aaaaaaaaaaa2"
        sid_a = "aaaaaaa3-aaaa-4aaa-8aaa-aaaaaaaaaaa3"

        prompt_b = self._fake_prompt(
            self.repo_dir, "B", self.owners_cfg, release_branch="release/staging", release_sha=self.last_good_sha
        )
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=sid_b,
                prompt=prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.last_good_sha, session_id=sid_b),
            )
        finally:
            con.close()

        dispatched_owners: list[str] = []

        def fake_dispatch(_argv: list[str], prompt: str, require_session_id: bool = True) -> tuple[str, str]:
            if "Role: Owner C" in prompt:
                oid, sid = "C", sid_c
            elif "Role: Owner A" in prompt:
                oid, sid = "A", sid_a
            else:
                raise AssertionError(f"Unexpected dispatch for prompt: {prompt}")
            dispatched_owners.append(oid)
            reply = _make_approval_reply(owner=oid, release_sha=self.last_good_sha, session_id=sid)
            c = sqlite3.connect(str(self.db_path))
            try:
                _insert_owner_session(c, self.archive_dir, session_id=sid, prompt=prompt, reply_text=reply)
            finally:
                c.close()
            return reply, sid

        stderr_buf = io.StringIO()
        gh = _DummyGH(["crates/foo/src/lib.rs"])
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value=self.owners_cfg),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B", "C"], "A")),
            mock.patch.object(ra, "build_owner_review_prompt", side_effect=self._fake_prompt),
            mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch),
            redirect_stderr(stderr_buf),
        ):
            _, _, decision, _, _, _ = run_owner_approval_gate(
                gh,
                "oahcom/AiMemoryBrainArchitecture",
                str(self.repo_dir),
                self.main_sha,
                self.main_sha,
                self.last_good_sha,
                "release/2026-12-09",
                "release/staging",
                [],
                [self.pr],
                [],
                timeout_per_pr=60,
                chatgpt_eval_cmd="echo dummy",
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *a, **kw: (True, []),
                ejected=[],
                verify_owner_session_fn=verify_owner_session_in_sqlite,
            )

        self.assertEqual(dispatched_owners, ["C", "A"])
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertTrue(decision.approved, decision.reason)
        self.assertIn(f"reused verified Owner B APPROVE from SQLite", stderr_buf.getvalue())

    def test_stage1_and_stage2_full_resume_zero_dispatches(self) -> None:
        sid_b = "bbbbbbb1-bbbb-4bbb-8bbb-bbbbbbbbbbb1"
        sid_a = "bbbbbbb2-bbbb-4bbb-8bbb-bbbbbbbbbbb2"

        prompt_b = self._fake_prompt(
            self.repo_dir, "B", self.owners_cfg, release_branch="release/staging", release_sha=self.last_good_sha
        )
        ap_b = ra.OwnerApproval(owner="B", release_sha=self.last_good_sha, session_id=sid_b, verdict="APPROVE")
        prompt_a = self._fake_prompt(
            self.repo_dir,
            "A",
            self.owners_cfg,
            release_branch="release/staging",
            release_sha=self.last_good_sha,
            prior_module_approvals=[ap_b],
        )
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=sid_b,
                prompt=prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.last_good_sha, session_id=sid_b),
            )
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=sid_a,
                prompt=prompt_a,
                reply_text=_make_approval_reply(owner="A", release_sha=self.last_good_sha, session_id=sid_a),
            )
        finally:
            con.close()

        stderr_buf = io.StringIO()
        gh = _DummyGH(["crates/foo/src/lib.rs"])
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value=self.owners_cfg),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "build_owner_review_prompt", side_effect=self._fake_prompt),
            mock.patch.object(
                ra,
                "dispatch_chatgpt_owner_eval_with_session",
                side_effect=AssertionError("should not dispatch when all owners verified in SQLite"),
            ),
            redirect_stderr(stderr_buf),
        ):
            _, _, decision, _, _, _ = run_owner_approval_gate(
                gh,
                "oahcom/AiMemoryBrainArchitecture",
                str(self.repo_dir),
                self.main_sha,
                self.main_sha,
                self.last_good_sha,
                "release/2026-12-09",
                "release/staging",
                [],
                [self.pr],
                [],
                timeout_per_pr=60,
                chatgpt_eval_cmd="echo dummy",
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *a, **kw: (True, []),
                ejected=[],
                verify_owner_session_fn=verify_owner_session_in_sqlite,
            )

        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertTrue(decision.approved, decision.reason)
        log = stderr_buf.getvalue()
        self.assertIn("reused verified Owner B APPROVE from SQLite", log)
        self.assertIn("reused verified Owner A APPROVE from SQLite", log)

    def test_pr_worker_session_not_reused_as_owner_and_empty_db_falls_back_to_dispatch(self) -> None:
        worker_sid = "ccccccc1-cccc-4ccc-8ccc-ccccccccccc1"
        fresh_b_sid = "ccccccc2-cccc-4ccc-8ccc-ccccccccccc2"
        fresh_a_sid = "ccccccc3-cccc-4ccc-8ccc-ccccccccccc3"
        pr_with_worker = CandidatePR(
            number=102,
            title="feat: worker collision",
            head_sha="2" * 40,
            created_at="2026-12-09T00:00:00Z",
            is_draft=False,
            labels=["ready-for-release"],
            checks={},
            comments=[
                f'<!-- AIMBA_REVIEW_EVIDENCE: {{"head_sha":"{"2" * 40}","worker_session":"{worker_sid}",'
                f'"reviewer_1":"ddddddd1-dddd-4ddd-8ddd-ddddddddddd1","reviewer_2":"ddddddd2-dddd-4ddd-8ddd-ddddddddddd2","verdict":"APPROVE_2X"}} -->'
            ],
            base_branch="main",
        )

        prompt_b = self._fake_prompt(
            self.repo_dir, "B", self.owners_cfg, release_branch="release/staging", release_sha=self.last_good_sha
        )
        con = _init_db(self.db_path)
        try:
            _insert_owner_session(
                con,
                self.archive_dir,
                session_id=worker_sid,
                prompt=prompt_b,
                reply_text=_make_approval_reply(owner="B", release_sha=self.last_good_sha, session_id=worker_sid),
            )
        finally:
            con.close()

        dispatched: list[str] = []

        def fake_dispatch(_argv: list[str], prompt: str, require_session_id: bool = True) -> tuple[str, str]:
            oid, sid = ("B", fresh_b_sid) if "Role: Owner B" in prompt else ("A", fresh_a_sid)
            dispatched.append(oid)
            reply = _make_approval_reply(owner=oid, release_sha=self.last_good_sha, session_id=sid)
            c = sqlite3.connect(str(self.db_path))
            try:
                _insert_owner_session(c, self.archive_dir, session_id=sid, prompt=prompt, reply_text=reply)
            finally:
                c.close()
            return reply, sid

        gh = _DummyGH(["crates/foo/src/lib.rs"])
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value=self.owners_cfg),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "build_owner_review_prompt", side_effect=self._fake_prompt),
            mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch),
        ):
            _, _, decision, _, _, _ = run_owner_approval_gate(
                gh,
                "oahcom/AiMemoryBrainArchitecture",
                str(self.repo_dir),
                self.main_sha,
                self.main_sha,
                self.last_good_sha,
                "release/2026-12-09",
                "release/staging",
                [],
                [pr_with_worker],
                [],
                timeout_per_pr=60,
                chatgpt_eval_cmd="echo dummy",
                approval_issue=None,
                session_db=str(self.db_path),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *a, **kw: (True, []),
                ejected=[],
                verify_owner_session_fn=verify_owner_session_in_sqlite,
            )

        self.assertEqual(dispatched, ["B", "A"])
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertTrue(decision.approved, decision.reason)

        # Also verify empty/corrupt DB falls back cleanly to dispatch when verify_owner_session_fn is mocked
        empty_db = self.root / "empty.sqlite3"
        empty_db.write_text("", encoding="utf-8")
        dispatched2: list[str] = []

        def fake_dispatch2(_argv: list[str], prompt: str, require_session_id: bool = True) -> tuple[str, str]:
            oid, sid = ("B", fresh_b_sid) if "Role: Owner B" in prompt else ("A", fresh_a_sid)
            dispatched2.append(oid)
            return _make_approval_reply(owner=oid, release_sha=self.last_good_sha, session_id=sid), sid

        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value=self.owners_cfg),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B"], "A")),
            mock.patch.object(ra, "build_owner_review_prompt", side_effect=self._fake_prompt),
            mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch2),
        ):
            _, _, decision2, _, _, _ = run_owner_approval_gate(
                gh,
                "oahcom/AiMemoryBrainArchitecture",
                str(self.repo_dir),
                self.main_sha,
                self.main_sha,
                self.last_good_sha,
                "release/2026-12-09",
                "release/staging",
                [],
                [self.pr],
                [],
                timeout_per_pr=60,
                chatgpt_eval_cmd="echo dummy",
                approval_issue=None,
                session_db=str(empty_db),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *a, **kw: (True, []),
                ejected=[],
                verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
            )

        self.assertEqual(dispatched2, ["B", "A"])
        self.assertIsNotNone(decision2)
        assert decision2 is not None
        self.assertTrue(decision2.approved)


if __name__ == "__main__":
    unittest.main()
