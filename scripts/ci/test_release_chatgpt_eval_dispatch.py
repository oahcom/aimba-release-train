"""Unit tests for scripts/ci/chatgpt_eval_dispatch.py."""

from __future__ import annotations

import json
import os
import sys
import shutil
import subprocess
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


class TestIssue46FailClosedHardening(unittest.TestCase):
    def test_poll_job_continues_on_allowed_non_terminal_states_and_returns_on_succeeded(self) -> None:
        states = iter([
            {"status": "queued"},
            {"status": "pending"},
            {"status": "running"},
            {"status": "succeeded", "result": {"conversation_id": "conv-ok"}},
        ])
        sleeps: list[float] = []
        client = SimpleNamespace(get_job=lambda **_kw: next(states))
        result = disp._poll_job(client, "job-seq-1", timeout_seconds=30, sleep_fn=sleeps.append)
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(sleeps, [2.0, 2.0, 2.0])

    def test_poll_job_fails_closed_immediately_on_unknown_or_other_terminal_states(self) -> None:
        for bad_status in ("cancelled", "expired", "dead_letter", "", "mystery_terminal"):
            with self.subTest(status=bad_status):
                sleeps: list[float] = []
                client = SimpleNamespace(get_job=lambda **_kw: {"status": bad_status, "job_id": "job-x"})
                with self.assertRaises(RuntimeError) as ctx:
                    disp._poll_job(client, "job-x", timeout_seconds=1800, sleep_fn=sleeps.append)
                self.assertEqual(sleeps, [])
                self.assertIn("job-x", str(ctx.exception))
                self.assertIn(repr(bad_status), str(ctx.exception))

    def test_resolve_outcome_unknown_retries_fails_closed_on_invalid_values(self) -> None:
        self.assertEqual(disp._resolve_outcome_unknown_retries({}), disp.DEFAULT_OUTCOME_UNKNOWN_RETRIES)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": "0"}), 0)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": "5"}), 5)
        for bad_val in ("abc", "1.5", "-1", "6", "999"):
            with self.subTest(value=bad_val):
                with self.assertRaises(ValueError):
                    disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": bad_val})

    def test_baseline_digest_default_path_is_md_and_rejects_non_object_json(self) -> None:
        self.assertEqual(disp.DEFAULT_BASELINE_DIGEST_PATH, "/var/lib/aimba/baseline_digest.md")
        with tempfile.TemporaryDirectory() as tmp:
            default_missing = Path(tmp) / "missing_default.md"
            with mock.patch.object(disp, "DEFAULT_BASELINE_DIGEST_PATH", str(default_missing)):
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_EXPECTED_MAIN_SHA": "a" * 40}), 4)
            digest_md = Path(tmp) / "baseline_digest.md"
            digest_md.write_text("", encoding="utf-8")
            with mock.patch.object(disp, "DEFAULT_BASELINE_DIGEST_PATH", str(digest_md)):
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_EXPECTED_MAIN_SHA": "a" * 40}), 4)
            digest_md.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
            self.assertEqual(
                disp._verify_baseline_digest(
                    {"AIMBA_BASELINE_DIGEST_PATH": str(digest_md), "AIMBA_EXPECTED_MAIN_SHA": "a" * 40}
                ),
                6,
            )
            valid = {
                "head_sha": "a" * 40,
                "required_contexts": ["pytest"],
                "architecture_red_lines": ["fail-closed"],
            }
            digest_md.write_text(json.dumps(valid), encoding="utf-8")
            (Path(tmp) / "baseline_digest.json").write_text("{corrupt", encoding="utf-8")
            with mock.patch.object(disp, "DEFAULT_BASELINE_DIGEST_PATH", str(digest_md)):
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_EXPECTED_MAIN_SHA": "a" * 40}), 0)

    def test_production_caller_wiring_end_to_end_and_fail_closed_propagation(self) -> None:
        import io
        import subprocess
        import owner_gate_state as ra

        sha = "a" * 40
        conv_uuid = "11111111-2222-3333-4444-555555555555"
        with tempfile.TemporaryDirectory() as tmp:
            digest_json = Path(tmp) / "baseline_digest.json"
            digest_json.write_text(
                json.dumps({"head_sha": sha, "required_contexts": ["pytest"], "architecture_red_lines": ["fc"]}),
                encoding="utf-8",
            )

            def make_fake_subprocess_run(client: _FakeSoMcpClient, calls: list[list[str]]):
                fake_cls = SimpleNamespace(from_env=lambda _db, execution_mode="gateway": client)
                fake_mod = SimpleNamespace(ChatGPTDirectClient=fake_cls)

                def fake_run(cmd, *, input="", capture_output=True, text=True, timeout=None, check=True):
                    calls.append(list(cmd))
                    stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
                    env_patch = {
                        "AIMBA_BASELINE_DIGEST_PATH": str(digest_json),
                        "AIMBA_EXPECTED_MAIN_SHA": sha,
                    }
                    rc = 0
                    try:
                        with (
                            mock.patch.dict(os.environ, env_patch, clear=False),
                            mock.patch.dict(
                                sys.modules,
                                {
                                    "src": SimpleNamespace(),
                                    "src.session_ops": SimpleNamespace(),
                                    "src.session_ops.chatgpt_direct_client": fake_mod,
                                },
                            ),
                            mock.patch.object(disp, "_drop_privs"),
                            mock.patch.object(sys, "stdin", io.StringIO(input)),
                            mock.patch.object(sys, "stdout", stdout_buf),
                            mock.patch.object(sys, "stderr", stderr_buf),
                        ):
                            rc = disp.main()
                    except Exception as exc:
                        rc = 1
                        stderr_buf.write(f"{type(exc).__name__}: {exc}\n")
                    if check and rc != 0:
                        raise subprocess.CalledProcessError(
                            returncode=rc,
                            cmd=cmd,
                            output=stdout_buf.getvalue(),
                            stderr=stderr_buf.getvalue(),
                        )
                    return subprocess.CompletedProcess(
                        args=cmd,
                        returncode=rc,
                        stdout=stdout_buf.getvalue(),
                        stderr=stderr_buf.getvalue(),
                    )

                return fake_run

            # 1. Happy path through release_approval.dispatch_owner_eval_with_retry -> subprocess -> disp.main()
            fake_client = _FakeSoMcpClient(
                job_outcomes=[
                    {"status": "succeeded", "result": {"conversation_id": conv_uuid, "account": "acct-4"}},
                    {"status": "succeeded", "result": {}},
                ],
                session_pages={
                    (conv_uuid, None): {
                        "messages": [{"role": "assistant", "message_id": "m1", "content": "APPROVED_BODY"}]
                    }
                },
            )
            ok_calls: list[list[str]] = []
            with mock.patch.object(ra.subprocess, "run", side_effect=make_fake_subprocess_run(fake_client, ok_calls)):
                reply, sid = ra.dispatch_owner_eval_with_retry(
                    ["python3", "scripts/ci/chatgpt_eval_dispatch.py"],
                    "owner review prompt",
                    max_attempts=1,
                )
            self.assertEqual(reply, "APPROVED_BODY")
            self.assertEqual(sid, conv_uuid)
            self.assertEqual(len(ok_calls), 1)

            # 2. Fail-Closed propagation on cancelled job status through caller (no hang, no silent retry)
            cancelled_client = _FakeSoMcpClient(
                job_outcomes=[{"status": "cancelled", "job_id": "job-cancel-1"}],
                session_pages={},
            )
            cancel_calls: list[list[str]] = []
            with mock.patch.object(ra.subprocess, "run", side_effect=make_fake_subprocess_run(cancelled_client, cancel_calls)):
                with self.assertRaisesRegex(RuntimeError, "cancelled"):
                    ra.dispatch_owner_eval_with_retry(
                        ["python3", "scripts/ci/chatgpt_eval_dispatch.py"],
                        "owner review prompt",
                        max_attempts=3,
                        retry_delay_seconds=0.0,
                    )
            self.assertEqual(len(cancel_calls), 1)



    def test_baseline_digest_single_source_md_and_strict_fail_closed_checks(self) -> None:
        sha = "a" * 40
        valid = {"head_sha": sha, "required_contexts": ["pytest"], "architecture_red_lines": ["fc"]}
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "baseline_digest.json"
            md_path = Path(tmp) / "baseline_digest.md"

            md_path.write_text(json.dumps(valid), encoding="utf-8")
            with mock.patch.object(disp, "DEFAULT_BASELINE_DIGEST_PATH", str(md_path)):
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_EXPECTED_MAIN_SHA": sha}), 0)
                self.assertEqual(
                    disp._verify_baseline_digest(
                        {"AIMBA_BASELINE_DIGEST_PATH": str(json_path), "AIMBA_EXPECTED_MAIN_SHA": sha}
                    ),
                    4,
                )
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_EXPECTED_MAIN_SHA": "b" * 40}), 7)

                # Plain Markdown in .md fails closed (6)
                md_path.write_text("# Baseline\nnot json", encoding="utf-8")
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_EXPECTED_MAIN_SHA": sha}), 6)

                # Stale .md fails closed (5)
                md_path.write_text(json.dumps(valid), encoding="utf-8")
                old_ts = os.path.getmtime(md_path) - 7200
                os.utime(md_path, (old_ts, old_ts))
                self.assertEqual(
                    disp._verify_baseline_digest(
                        {"AIMBA_EXPECTED_MAIN_SHA": sha, "AIMBA_BASELINE_MAX_AGE_SECONDS": "60"}
                    ),
                    5,
                )

                os.utime(md_path, None)
                json_path.write_text("{bad-json", encoding="utf-8")
                self.assertEqual(disp._verify_baseline_digest({"AIMBA_EXPECTED_MAIN_SHA": sha}), 0)


class TestSnapshotOwnerVerdictImportRegression(unittest.TestCase):
    def test_snapshot_launch_resolves_owner_verdict_after_snapshot_unreadable(self) -> None:
        """Real subprocess regression matching run_from_main turbo snapshot launch.

        Copies scripts/ci into <tmp>/main-scripts-snapshots/<sha>/scripts/ci,
        imports chatgpt_eval_dispatch.py with cwd=/tmp and clean env (no PYTHONPATH),
        then chmods main-scripts-snapshots to 0000 to mirror _drop_privs() to so-mcp
        losing traversal on 0700 root:root snapshot directories.
        """
        repo_ci = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as td:
            snap_parent = Path(td) / "main-scripts-snapshots"
            snap_ci = snap_parent / ("a" * 40) / "scripts" / "ci"
            shutil.copytree(repo_ci, snap_ci)
            probe_code = f"""
import importlib.util
import os
import sys

snap_parent = {str(snap_parent)!r}
snap_ci = {str(snap_ci)!r}
dispatch_path = os.path.join(snap_ci, "chatgpt_eval_dispatch.py")
sys.path.insert(0, snap_ci)
spec = importlib.util.spec_from_file_location("chatgpt_eval_dispatch", dispatch_path)
mod = importlib.util.module_from_spec(spec)
sys.modules["chatgpt_eval_dispatch"] = mod
spec.loader.exec_module(mod)
mod._preload_ci_modules_before_drop_privs()

os.chmod(snap_parent, 0o000)
try:
    assert "owner_verdict" in sys.modules, "owner_verdict not preloaded"
    assert "scripts.ci.owner_verdict" in sys.modules, "scripts.ci.owner_verdict alias missing"
    assert sys.modules["owner_verdict"] is sys.modules["scripts.ci.owner_verdict"]
    import release_train_receipt_ledger as ledger
    import release_train_common as common
    assert common._ra.VERDICT_APPROVE == "APPROVE"
    sha = "a" * 40
    sid = "11111111-2222-3333-4444-555555555555"
    prompt = f"Role: Owner K\\nrelease_sha: {{sha}}\\nAIMBA_RELEASE_APPROVAL:"
    reply = (
        "AIMBA_RELEASE_APPROVAL:\\n"
        "owner: K\\n"
        f"release_sha: {{sha}}\\n"
        f"session_id: {{sid}}\\n"
        "verdict: APPROVE\\n"
        "rejected_prs: none\\n"
        "summary: Verified snapshot import after privilege drop.\\n"
    )
    reason = ledger.detect_transient_gemini_bridge_reply(reply, prompt=prompt, expected_session_id=sid)
    assert reason is None, f"unexpected transient reason: {{reason!r}}"
finally:
    os.chmod(snap_parent, 0o700)
print("SNAPSHOT_IMPORT_OK")
"""
            clean_env = {"PATH": os.environ.get("PATH", ""), "HOME": td}
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe_code],
                cwd="/tmp",
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"snapshot import regression failed (rc={proc.returncode})\nstdout={proc.stdout}\nstderr={proc.stderr}",
            )
            self.assertIn("SNAPSHOT_IMPORT_OK", proc.stdout)

    def test_main_preloads_ci_modules_before_drop_privs(self) -> None:
        order: list[str] = []
        with (
            mock.patch.object(disp, "_verify_baseline_digest", return_value=0),
            mock.patch.object(disp, "_preload_ci_modules_before_drop_privs", side_effect=lambda: order.append("preload")),
            mock.patch.object(disp, "_drop_privs", side_effect=lambda: (order.append("drop"), (_ for _ in ()).throw(SystemExit(0)))),
            mock.patch.object(sys, "stdin", SimpleNamespace(read=lambda: "prompt")),
        ):
            with self.assertRaises(SystemExit):
                disp.main()
        self.assertEqual(order, ["preload", "drop"])


if __name__ == "__main__":
    unittest.main()
