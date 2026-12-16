"""Behavior-contract tests for owner_gate_state (ChatGPT SQLite scanner, receipts, locks, concurrency, dispatch)."""
from __future__ import annotations

import contextlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import owner_gate_state as ogs
from scripts.ci import owner_verdict as ov

SHA = "c" * 40
SID = "33333333-3333-4333-8333-333333333333"
SID2 = "44444444-4444-4444-8444-444444444444"


def _make_approval_reply(owner: str = "B", sha: str = SHA, sid: str = SID, verdict: str = "APPROVE") -> str:
    return (
        "Review complete.\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {sid}\n"
        f"verdict: {verdict}\n"
        "rejected_prs: none\n"
        "summary: verified diff and unit tests cleanly\n"
    )


def _init_chatgpt_jobs_db(db_path: Path, rows: list[tuple[str, str, str, str, str]]) -> None:
    import json as _json
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE chatgpt_jobs ("
            "operation TEXT, conversation_id TEXT, status TEXT, "
            "arguments_json TEXT, result_json TEXT, completed_at TEXT)"
        )
        import hashlib as _hashlib
        for idx, (sid, status, prompt, reply, ts) in enumerate(rows):
            arch = db_path.parent / f"reply_{idx}.txt"
            arch.write_text(reply, encoding="utf-8")
            rsha = _hashlib.sha256(reply.encode("utf-8")).hexdigest()
            res_obj = {"archive_path": str(arch), "reply_sha256": rsha, "reply_state": "captured", "receipt_durable": True, "conversation_id": sid}
            conn.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, ?, ?, ?, ?, ?)",
                ("session.send", sid, status, _json.dumps({"prompt": prompt}), _json.dumps(res_obj), ts),
            )
        conn.commit()
    finally:
        conn.close()


@contextlib.contextmanager
def _noop_lock(_path, **_kw):
    yield


class TestOwnerGateStateAndDispatchContract(unittest.TestCase):
    def test_chatgpt_jobs_sqlite_canonical_scanner_and_verifier(self) -> None:
        prompt = f"Review release_sha={SHA} for owner B."
        reply = _make_approval_reply(owner="B", sha=SHA, sid=SID, verdict="APPROVE")

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.sqlite3"
            _init_chatgpt_jobs_db(
                db,
                [
                    (SID, "succeeded", prompt, reply, "2026-12-16T01:00:00Z"),
                    (SID2, "failed", prompt, reply, "2026-12-16T02:00:00Z"),
                ],
            )

            hit = ogs.find_reusable_owner_approval_in_receipts(
                db,
                release_sha=SHA,
                expected_owner="B",
                expected_prompt=prompt,
                owner_prompt_matcher=lambda p, o: f"owner {o}" in p,
                verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
            )
            self.assertIsNotNone(hit)
            found, source = hit
            self.assertEqual(found.owner, "B")
            self.assertEqual(found.session_id, SID)
            self.assertEqual(found.verdict, ov.VERDICT_APPROVE)
            self.assertTrue(bool(source))

            # Forbidden session must be skipped
            skipped = ogs.find_reusable_owner_approval_in_receipts(
                db,
                release_sha=SHA,
                expected_owner="B",
                expected_prompt=prompt,
                owner_prompt_matcher=lambda p, o: f"owner {o}" in p,
                forbidden_sessions=(SID,),
                verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
            )
            self.assertIsNone(skipped)

            # Prompt mismatch must fail closed
            wrong_prompt = ogs.find_reusable_owner_approval_in_receipts(
                db,
                release_sha=SHA,
                expected_owner="B",
                expected_prompt="different prompt for owner B",
                owner_prompt_matcher=lambda p, o: f"owner {o}" in p,
                verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
            )
            self.assertIsNone(wrong_prompt)

    def test_attempt_lock_reserve_conflict_release_and_transient_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_state.json"
            ok1 = ogs.try_reserve_attempt_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 101, 1, SHA,
                lock_fn=_noop_lock, max_runs=2, now_fn=lambda: 1000.0, pid_fn=lambda: 12345,
                is_pid_alive_fn=lambda _pid: True,
            )
            self.assertTrue(ok1)

            # Second concurrent reservation for same PR+SHA+run while active must fail closed
            ok2 = ogs.try_reserve_attempt_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 101, 1, SHA,
                lock_fn=_noop_lock, max_runs=2, now_fn=lambda: 1005.0, pid_fn=lambda: 99999,
                is_pid_alive_fn=lambda _pid: True,
            )
            self.assertFalse(ok2)

            # Transient rollback releases the lock cleanly so a retry can reserve
            rolled = ogs.release_reserved_attempt_on_transient_error_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 101, 1, SHA,
                lock_fn=_noop_lock, max_rollbacks=1,
            )
            self.assertTrue(rolled)

            ok3 = ogs.try_reserve_attempt_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 101, 1, SHA,
                lock_fn=_noop_lock, max_runs=2, now_fn=lambda: 1010.0, pid_fn=lambda: 54321,
                is_pid_alive_fn=lambda _pid: True,
            )
            self.assertTrue(ok3)

    def test_concurrency_and_budget_env_resolvers_bounded(self) -> None:
        with mock.patch.dict(
            os.environ,
            {
                "AIMBA_OWNER_GATE_MAX_CONCURRENT_PRS": "999",
                "AIMBA_OWNER_GATE_MAX_IN_FLIGHT_DISPATCHES": "0",
                "AIMBA_OWNER_GATE_TIME_BUDGET_SECONDS": "120",
            },
            clear=False,
        ):
            self.assertLessEqual(ogs.resolve_max_concurrent_prs(), 16)
            self.assertGreaterEqual(ogs.resolve_max_in_flight_dispatches(), 1)
            self.assertGreaterEqual(ogs.resolve_time_budget_seconds(), 1.0)

    def test_is_transient_dispatch_result_classification(self) -> None:
        self.assertTrue(ogs.is_transient_dispatch_result({"returncode": 1, "stderr": "HTTP 429 rate limit exceeded"}))
        self.assertTrue(ogs.is_transient_dispatch_result({"returncode": 124, "stderr": "timed out"}))
        self.assertFalse(ogs.is_transient_dispatch_result({"returncode": 0, "stderr": ""}))

    def test_dispatch_chatgpt_owner_eval_with_session_parses_verified_stderr(self) -> None:
        reply_text = _make_approval_reply()
        fake_proc = mock.Mock(
            returncode=0,
            stdout=reply_text,
            stderr=f"verified_conversation_id={SID}\n",
        )
        with mock.patch("subprocess.run", return_value=fake_proc):
            reply, sid = ogs.dispatch_chatgpt_owner_eval_with_session(["echo", "ok"], "prompt text")
        self.assertEqual(sid, SID)
        self.assertIn("AIMBA_RELEASE_APPROVAL", reply)


if __name__ == "__main__":
    unittest.main()
