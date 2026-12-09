"""Unit tests for scripts/ci/chatgpt_eval_dispatch.py."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest import mock
from pathlib import Path

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import chatgpt_eval_dispatch as disp


class _FakeSoMcpClient:
    """In-memory fake for ChatGPTDirectClient covering enqueue, get_job, and read_session."""

    def __init__(self, job_outcomes: list[dict], session_pages: dict[tuple[str, int | None], dict]):
        self.job_outcomes = list(job_outcomes)
        self.session_pages = dict(session_pages)
        self.enqueued: list[dict] = []
        self._jobs: dict[str, dict] = {}
        self._seq = 0

    def enqueue(self, *, principal_id: str, tenant_id: str, operation: str, arguments: dict, idempotency_key: str) -> dict:
        self._seq += 1
        job_id = f"job-{self._seq}"
        self.enqueued.append(
            {
                "job_id": job_id,
                "principal_id": principal_id,
                "tenant_id": tenant_id,
                "operation": operation,
                "arguments": dict(arguments),
                "idempotency_key": idempotency_key,
            }
        )
        self._jobs[job_id] = self.job_outcomes.pop(0)
        return {"job_id": job_id}

    def get_job(self, *, principal_id: str, tenant_id: str, job_id: str) -> dict:
        return self._jobs[job_id]

    def read_session(
        self,
        *,
        principal_id: str,
        tenant_id: str,
        conversation_id: str,
        limit: int = 10,
        message_id: str | None = None,
        content_offset: int | None = None,
    ) -> dict:
        return self.session_pages[(conversation_id, content_offset)]


class TestResolveAccount(unittest.TestCase):
    def test_defaults_to_auto_without_env_override(self) -> None:
        self.assertEqual(disp._resolve_account({}), "auto")
        self.assertEqual(disp._resolve_account({"AIMBA_OWNER_ACCOUNT": ""}), "auto")
        self.assertEqual(disp._resolve_account({"AIMBA_OWNER_ACCOUNT": "   "}), "auto")
        self.assertEqual(disp._resolve_account({"AIMBA_OWNER_ACCOUNT": "AUTO"}), "auto")
        self.assertEqual(disp._resolve_account({"AIMBA_OWNER_ACCOUNT": "auto"}), "auto")

    def test_honors_explicit_non_auto_override(self) -> None:
        self.assertEqual(disp._resolve_account({"AIMBA_OWNER_ACCOUNT": "acct-3"}), "acct-3")
        self.assertEqual(disp._resolve_account({"AIMBA_OWNER_ACCOUNT": "  acct-7  "}), "acct-7")

    def test_no_client_side_rotation_or_sqlite_pinning_helpers(self) -> None:
        self.assertFalse(hasattr(disp, "_select_account"))
        self.assertFalse(hasattr(disp, "ROTATION_PATH"))


class TestDispatchWithRetry(unittest.TestCase):
    def test_cold_start_delegates_auto_and_forwards_resolved_account_to_send(self) -> None:
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "succeeded", "result": {"conversation_id": "conv-1", "account": "acct-2"}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-1", None): {
                    "messages": [{"role": "assistant", "message_id": "m1", "content": "APPROVE"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "review prompt",
            env={},
            create_timeout=60,
            send_timeout=60,
            sleep_fn=lambda _: None,
        )
        self.assertEqual((cid, acct, reply), ("conv-1", "acct-2", "APPROVE"))
        self.assertEqual(len(client.enqueued), 2)
        self.assertEqual(client.enqueued[0]["operation"], "session.create")
        self.assertEqual(client.enqueued[0]["arguments"]["account"], "auto")
        self.assertEqual(client.enqueued[1]["operation"], "session.send")
        self.assertEqual(client.enqueued[1]["arguments"]["account"], "acct-2")
        self.assertEqual(client.enqueued[1]["arguments"]["conversation_id"], "conv-1")

    def test_send_falls_back_to_auto_when_create_omits_resolved_account(self) -> None:
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "succeeded", "result": {"conversation_id": "conv-2"}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-2", None): {
                    "messages": [{"role": "assistant", "message_id": "m1", "content": "OK"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "prompt",
            env={},
            create_timeout=60,
            send_timeout=60,
            sleep_fn=lambda _: None,
        )
        self.assertEqual((cid, acct, reply), ("conv-2", "auto", "OK"))
        self.assertEqual(client.enqueued[0]["arguments"]["account"], "auto")
        self.assertEqual(client.enqueued[1]["arguments"]["account"], "auto")

    def test_outcome_unknown_retry_keeps_delegating_auto_to_somcp(self) -> None:
        sleeps: list[float] = []
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "succeeded", "result": {"conversation_id": "conv-a", "account": "acct-1"}},
                {"status": "failed", "error": {"code": "OUTCOME_UNKNOWN", "message": "timeout"}},
                {"status": "succeeded", "result": {"conversation_id": "conv-b", "account": "acct-3"}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-b", None): {
                    "messages": [{"role": "assistant", "message_id": "m2", "content": "APPROVED"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "prompt",
            env={},
            create_timeout=60,
            send_timeout=60,
            max_retries=2,
            backoff_seconds=3.0,
            sleep_fn=sleeps.append,
        )
        self.assertEqual((cid, acct, reply), ("conv-b", "acct-3", "APPROVED"))
        self.assertEqual(sleeps, [3.0])
        creates = [item for item in client.enqueued if item["operation"] == "session.create"]
        self.assertEqual([c["arguments"]["account"] for c in creates], ["auto", "auto"])

    def test_non_outcome_unknown_failure_fails_closed_without_retry(self) -> None:
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "failed", "error": {"code": "AUTH_REQUIRED", "message": "relogin"}},
            ],
            session_pages={},
        )
        with self.assertRaises(RuntimeError) as ctx:
            disp._dispatch_with_retry(
                client,
                "prompt",
                env={},
                create_timeout=60,
                send_timeout=60,
                max_retries=3,
                sleep_fn=lambda _: None,
            )
        self.assertIn("AUTH_REQUIRED", str(ctx.exception))
        self.assertEqual(len(client.enqueued), 1)

    def test_explicit_account_override_passed_through(self) -> None:
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "succeeded", "result": {"conversation_id": "conv-9", "account": "acct-9"}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-9", None): {
                    "messages": [{"role": "assistant", "message_id": "m9", "content": "DONE"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "prompt",
            env={"AIMBA_OWNER_ACCOUNT": "acct-9"},
            create_timeout=60,
            send_timeout=60,
            sleep_fn=lambda _: None,
        )
        self.assertEqual((cid, acct, reply), ("conv-9", "acct-9", "DONE"))
        self.assertEqual(client.enqueued[0]["arguments"]["account"], "acct-9")
        self.assertEqual(client.enqueued[1]["arguments"]["account"], "acct-9")

    def test_reuse_session_id_defaults_to_auto_and_does_not_retry_unless_allowed(self) -> None:
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "failed", "error": {"code": "OUTCOME_UNKNOWN", "message": "lost"}},
            ],
            session_pages={},
        )
        with self.assertRaises(RuntimeError):
            disp._dispatch_with_retry(
                client,
                "prompt",
                env={},
                create_timeout=60,
                send_timeout=60,
                reuse_session_id="conv-fixed",
                allow_new_session_on_retry=False,
                max_retries=2,
                sleep_fn=lambda _: None,
            )
        self.assertEqual(len(client.enqueued), 1)
        self.assertEqual(client.enqueued[0]["operation"], "session.send")
        self.assertEqual(client.enqueued[0]["arguments"]["account"], "auto")
        self.assertEqual(client.enqueued[0]["arguments"]["conversation_id"], "conv-fixed")


class TestPaginationAndBaselineDigest(unittest.TestCase):
    def test_paginated_reply_reassembles_contiguous_chunks(self) -> None:
        client = _FakeSoMcpClient(
            job_outcomes=[],
            session_pages={
                ("conv-p", None): {
                    "messages": [
                        {
                            "role": "assistant",
                            "message_id": "m1",
                            "content": "hello ",
                            "content_truncated": True,
                            "next_content_offset": 6,
                        }
                    ]
                },
                ("conv-p", 6): {
                    "messages": [
                        {
                            "role": "assistant",
                            "message_id": "m1",
                            "content": "world",
                            "content_truncated": False,
                            "next_content_offset": None,
                        }
                    ]
                },
            },
        )
        self.assertEqual(disp._read_full_last_assistant_message(client, "conv-p"), "hello world")

    def test_paginated_reply_rejects_non_contiguous_offset(self) -> None:
        client = _FakeSoMcpClient(
            job_outcomes=[],
            session_pages={
                ("conv-bad", None): {
                    "messages": [
                        {
                            "role": "assistant",
                            "message_id": "m1",
                            "content": "abc",
                            "content_truncated": True,
                            "next_content_offset": 10,
                        }
                    ]
                }
            },
        )
        with self.assertRaises(RuntimeError) as ctx:
            disp._read_full_last_assistant_message(client, "conv-bad")
        self.assertIn("non-contiguous", str(ctx.exception))

    def test_verify_baseline_digest_fail_closed_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            digest = Path(td) / "baseline_digest.md"
            self.assertEqual(disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(digest)}), 4)

            digest.write_text("not-json", encoding="utf-8")
            self.assertEqual(disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(digest)}), 6)

            valid = {
                "head_sha": "a" * 40,
                "required_contexts": ["pytest"],
                "architecture_red_lines": ["fail-closed"],
            }
            digest.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": "b" * 40}
                ),
                7,
            )
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": "a" * 40}
                ),
                0,
            )

            stale_ts = os.path.getmtime(digest) - 7200
            os.utime(digest, (stale_ts, stale_ts))
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_BASELINE_MAX_AGE_SECONDS": "60"}
                ),
                5,
            )


    def test_explicit_override_retry_delegates_auto_on_outcome_unknown(self) -> None:
        sleeps: list[float] = []
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "succeeded", "result": {"conversation_id": "conv-1", "account": "acct-9"}},
                {"status": "failed", "error": {"code": "OUTCOME_UNKNOWN", "message": "timeout"}},
                {"status": "succeeded", "result": {"conversation_id": "conv-2", "account": "acct-5"}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-2", None): {
                    "messages": [{"role": "assistant", "message_id": "m2", "content": "APPROVED"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "review prompt",
            env={"AIMBA_OWNER_ACCOUNT": "acct-9"},
            create_timeout=60,
            send_timeout=60,
            max_retries=2,
            backoff_seconds=2.0,
            sleep_fn=sleeps.append,
        )
        self.assertEqual((cid, acct, reply), ("conv-2", "acct-5", "APPROVED"))
        self.assertEqual(sleeps, [2.0])
        creates = [item for item in client.enqueued if item["operation"] == "session.create"]
        self.assertEqual([c["arguments"]["account"] for c in creates], ["acct-9", "auto"])

    def test_baseline_digest_rejects_short_sha_prefixes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest = Path(tmp) / "baseline_digest.md"
            short_valid = {
                "head_sha": "a" * 12,
                "required_contexts": ["pytest"],
                "architecture_red_lines": ["fail-closed"],
            }
            digest.write_text(json.dumps(short_valid), encoding="utf-8")
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": "a" * 40}
                ),
                7,
            )
            full_valid = {
                "head_sha": "a" * 40,
                "required_contexts": ["pytest"],
                "architecture_red_lines": ["fail-closed"],
            }
            digest.write_text(json.dumps(full_valid), encoding="utf-8")
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": "a" * 12}
                ),
                7,
            )


    def test_baseline_digest_requires_expected_main_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest = Path(tmp) / "baseline_digest.md"
            valid = {
                "head_sha": "a" * 40,
                "required_contexts": ["pytest"],
                "architecture_red_lines": ["fail-closed"],
            }
            digest.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(
                disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(digest)}),
                7,
            )
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": "   "}
                ),
                7,
            )
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": "z" * 40}
                ),
                7,
            )


    def test_baseline_digest_rejects_uppercase_and_mixed_case_shas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            digest = Path(tmp) / "baseline_digest.md"
            valid = {"head_sha": "a" * 40, "required_contexts": ["pytest"], "architecture_red_lines": ["fail-closed"]}
            digest.write_text(json.dumps(valid), encoding="utf-8")
            for invalid_sha in ("A" * 40, "a" * 20 + "B" * 20):
                with self.subTest(field="expected", sha=invalid_sha[:4]):
                    self.assertEqual(disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": invalid_sha}), 7)
                digest.write_text(json.dumps(dict(valid, head_sha=invalid_sha)), encoding="utf-8")
                with self.subTest(field="digest", sha=invalid_sha[:4]):
                    self.assertEqual(disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(digest), "AIMBA_EXPECTED_MAIN_SHA": "a" * 40}), 7)

    def test_drop_privs_rejects_wrong_non_root_identity(self) -> None:
        fake_pw = SimpleNamespace(pw_uid=981, pw_gid=981, pw_dir="/var/lib/so-mcp")
        with (
            mock.patch.object(disp.pwd, "getpwnam", return_value=fake_pw),
            mock.patch.object(disp.os, "geteuid", return_value=1000),
            mock.patch.object(disp.os, "getresuid", return_value=(1000, 1000, 1000)),
            mock.patch.object(disp.os, "getresgid", return_value=(1000, 1000, 1000)),
            mock.patch.object(disp.os, "getgrouplist", return_value=[981]),
            mock.patch.object(disp.os, "getgroups", return_value=[1000]),
        ):
            with self.assertRaises(PermissionError):
                disp._drop_privs()

    def test_drop_privs_rejects_real_or_saved_root_uid_and_gid(self) -> None:
        fake_pw = SimpleNamespace(pw_uid=981, pw_gid=981, pw_dir="/var/lib/so-mcp")
        valid = (981, 981, 981)
        for bad_uids in ((0, 981, 981), (981, 981, 0)):
            with self.subTest(uids=bad_uids), mock.patch.multiple(disp.os, geteuid=mock.DEFAULT, getresuid=mock.DEFAULT, getresgid=mock.DEFAULT, getgrouplist=mock.DEFAULT, getgroups=mock.DEFAULT) as m:
                m["geteuid"].return_value=981; m["getresuid"].return_value=bad_uids; m["getresgid"].return_value=valid
                m["getgrouplist"].return_value=[981,1001]; m["getgroups"].return_value=[1001]
                with mock.patch.object(disp.pwd,"getpwnam",return_value=fake_pw), self.assertRaises(PermissionError):
                    disp._drop_privs()
        for bad_gids in ((0, 981, 981), (981, 981, 0)):
            with self.subTest(gids=bad_gids), mock.patch.multiple(disp.os, geteuid=mock.DEFAULT, getresuid=mock.DEFAULT, getresgid=mock.DEFAULT, getgrouplist=mock.DEFAULT, getgroups=mock.DEFAULT) as m:
                m["geteuid"].return_value=981; m["getresuid"].return_value=valid; m["getresgid"].return_value=bad_gids
                m["getgrouplist"].return_value=[981,1001]; m["getgroups"].return_value=[1001]
                with mock.patch.object(disp.pwd,"getpwnam",return_value=fake_pw), self.assertRaises(PermissionError):
                    disp._drop_privs()

    def test_drop_privs_rejects_unexpected_supplementary_groups(self) -> None:
        fake_pw = SimpleNamespace(pw_uid=981, pw_gid=981, pw_dir="/var/lib/so-mcp")
        for groups in ([1001, 0], [1001, 9999]):
            with self.subTest(groups=groups), ExitStack() as stack:
                for target, name, value in (
                    (disp.pwd,"getpwnam",mock.Mock(return_value=fake_pw)),
                    (disp.os,"geteuid",mock.Mock(return_value=981)),
                    (disp.os,"getresuid",mock.Mock(return_value=(981,981,981))),
                    (disp.os,"getresgid",mock.Mock(return_value=(981,981,981))),
                    (disp.os,"getgrouplist",mock.Mock(return_value=[981,1001])),
                    (disp.os,"getgroups",mock.Mock(return_value=groups)),
                ):
                    stack.enter_context(mock.patch.object(target,name,value))
                with self.assertRaises(PermissionError):
                    disp._drop_privs()

    def test_drop_privs_allows_target_user_identity(self) -> None:
        fake_pw=SimpleNamespace(pw_uid=981,pw_gid=981,pw_dir="/var/lib/so-mcp")
        with (
            mock.patch.object(disp.pwd,"getpwnam",return_value=fake_pw),
            mock.patch.object(disp.os,"geteuid",return_value=981),
            mock.patch.object(disp.os,"getresuid",return_value=(981,981,981)),
            mock.patch.object(disp.os,"getresgid",return_value=(981,981,981)),
            mock.patch.object(disp.os,"getgrouplist",return_value=[981,1001]),
            mock.patch.object(disp.os,"getgroups",return_value=[1001]),
            mock.patch.dict(disp.os.environ,{},clear=False),
        ):
            disp._drop_privs()
            self.assertEqual(disp.os.environ["USER"],disp.TARGET_USER)
            self.assertEqual(disp.os.environ["HOME"],"/var/lib/so-mcp")

    def test_drop_privs_drops_root_to_target_user(self) -> None:
        fake_pw=SimpleNamespace(pw_uid=981,pw_gid=981,pw_dir="/var/lib/so-mcp")
        state={"uids":(0,0,0),"gids":(0,0,0),"groups":[1001]}
        def fake_setgid(gid): state["gids"]=(gid,gid,gid)
        def fake_setuid(uid): state["uids"]=(uid,uid,uid)
        with (
            mock.patch.object(disp.pwd,"getpwnam",return_value=fake_pw),
            mock.patch.object(disp.os,"geteuid",side_effect=lambda:state["uids"][1]),
            mock.patch.object(disp.os,"getresuid",side_effect=lambda:state["uids"]),
            mock.patch.object(disp.os,"getresgid",side_effect=lambda:state["gids"]),
            mock.patch.object(disp.os,"getgrouplist",return_value=[981,1001]),
            mock.patch.object(disp.os,"getgroups",side_effect=lambda:state["groups"]),
            mock.patch.object(disp.os,"initgroups") as init,
            mock.patch.object(disp.os,"setgid",side_effect=fake_setgid),
            mock.patch.object(disp.os,"setuid",side_effect=fake_setuid),
            mock.patch.dict(disp.os.environ,{},clear=False),
        ):
            disp._drop_privs()
            init.assert_called_once_with(disp.TARGET_USER,981)
            self.assertEqual(state["uids"],(981,981,981))
            self.assertEqual(state["gids"],(981,981,981))


if __name__ == "__main__":
    unittest.main()
