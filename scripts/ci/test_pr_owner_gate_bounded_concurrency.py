#!/usr/bin/env python3
"""Anti-cheat integration & unit tests for PR Owner Gate Revised Plan A.

Tests real loopback HTTP server (:3393 simulation), real SQLite receipts + immutable
archives, real reverse verification & inner-track receipt reuse, real bounded
concurrency/staggering, real transient exit 5/7/503 rollback + fail-closed cap,
real subprocess group abort via stop_requested_fn/abort_event, GitHub write
serialization + 429 retry, and hard cycle deadline truncation.
"""
from __future__ import annotations

import http.server
import io
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import pr_preflight_cli
from scripts.ci import release_approval as ra
from scripts.ci import release_train_gemini_receipts as gemini_receipts
from scripts.ci import release_train_owner_scope as owner_scope
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci.release_train_eleven_questions import (
    ELEVEN_QUESTIONS,
    ELEVEN_QUESTIONS_PROMPT_BLOCK,
)
from scripts.ci.release_train_evidence import _owner_prompt_matches

BASE_SHA = "1" * 40
HEAD_SHA_1 = "a" * 40
HEAD_SHA_2 = "b" * 40
HEAD_SHA_3 = "c" * 40
HEAD_SHA_4 = "d" * 40
MAIN_SHA = "9" * 40


def _build_valid_11q_approval(
    owner: str,
    sha: str,
    verdict: str = "APPROVE",
    summary: str = "",
) -> str:
    eff_summary = summary or f"Verified all Owner {owner} diff invariants, rollback boundaries, and test evidence for {sha[:12]}."
    lines = [f"### Owner {owner} Review"]
    for qid, qtext in ELEVEN_QUESTIONS:
        lines.append(f"{qid}: 针对「{qtext}」已直接核查原始 diff 与测试日志，确认无回归与隐藏风险（{sha[:12]}）。")
    lines.extend([
        "",
        "AIMBA_RELEASE_APPROVAL:",
        f"owner: {owner}",
        f"release_sha: {sha}",
        "session_id: NOT_AVAILABLE",
        f"verdict: {verdict}",
        "rejected_prs: none",
        f"summary: {eff_summary}",
    ])
    return "\n".join(lines) + "\n"


def _make_owner_prompt(owner: str, sha: str, *, base_sha: str = BASE_SHA) -> str:
    return (
        f"# Release Review\n"
        f"- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n"
        f"- Role: Owner {owner}\n"
        f"- Candidate HEAD SHA: `{sha}`\n"
        f"- Base SHA: `{base_sha}`\n"
        f"{ELEVEN_QUESTIONS_PROMPT_BLOCK}\n"
        f"Output exact block:\n"
        f"AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"verdict: APPROVE | REQUEST_CHANGES\n"
        f"summary: <brief>\n"
        f"rejected_prs: []\n"
    )


def _make_pr(number: int, *, head_sha: str, base_sha: str = BASE_SHA, branch: str = "release/2026-12-14") -> dict[str, Any]:
    return {
        "number": number,
        "title": f"PR #{number}",
        "baseRefName": branch,
        "baseRefOid": base_sha,
        "headRefName": f"feat/pr-{number}",
        "headRefOid": head_sha,
        "isDraft": False,
        "isCrossRepository": False,
        "author": {"login": "dev-user"},
        "labels": [],
    }


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _FakeGeminiBridgeState:
    def __init__(
        self,
        *,
        fail_busy_first_n: int = 0,
        fail_ambiguous_503: bool = False,
        delay_seconds: float = 0.0,
        verdict_by_owner: dict[str, str] | None = None,
        return_timeout_504: bool = False,
    ) -> None:
        self.fail_busy_first_n = fail_busy_first_n
        self.fail_ambiguous_503 = fail_ambiguous_503
        self.delay_seconds = delay_seconds
        self.verdict_by_owner = dict(verdict_by_owner or {})
        self.return_timeout_504 = return_timeout_504
        self.lock = threading.Lock()
        self.send_count = 0
        self.active_sends = 0
        self.peak_active_sends = 0
        self.arrival_times: list[float] = []
        self.seen_owners: list[str] = []


def _start_fake_bridge(state: _FakeGeminiBridgeState) -> tuple[_ThreadedHTTPServer, str, threading.Thread]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                body = json.dumps({
                    "ok": True,
                    "extensionConnected": True,
                    "liveClients": 2,
                    "idleClients": 2,
                    "inFlight": state.active_sends,
                    "instanceId": "loopback-3393-sim",
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            if self.path != "/send":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            req_data = json.loads(raw)
            prompt = str(req_data.get("prompt") or "")
            owner, sha = gemini_receipts._extract_expected_approval_target(prompt)
            owner = owner or "B"
            sha = sha or HEAD_SHA_1

            with state.lock:
                state.send_count += 1
                call_num = state.send_count
                state.active_sends += 1
                if state.active_sends > state.peak_active_sends:
                    state.peak_active_sends = state.active_sends
                state.arrival_times.append(time.monotonic())
                state.seen_owners.append(owner)

            try:
                if state.delay_seconds > 0:
                    time.sleep(state.delay_seconds)
                if state.return_timeout_504:
                    body = json.dumps({"ok": False, "errorCode": "GEMINI_REPLY_TIMEOUT", "error": "timed out"}).encode("utf-8")
                    self.send_response(504)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if state.fail_ambiguous_503:
                    body = b"Service Temporarily Unavailable (upstream proxy)"
                    self.send_response(503)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if call_num <= state.fail_busy_first_n:
                    body = json.dumps({
                        "ok": False,
                        "errorCode": "GEMINI_CLIENTS_BUSY",
                        "error": "All 2 active Gemini tabs busy",
                    }).encode("utf-8")
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                verdict = state.verdict_by_owner.get(owner, "APPROVE")
                reply = _build_valid_11q_approval(owner, sha, verdict=verdict)
                body = json.dumps({
                    "ok": True,
                    "reply": reply,
                    "model": "Neon",
                    "mode": "task",
                    "chatId": f"chat-{call_num:04x}",
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                with state.lock:
                    state.active_sends -= 1

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}", t


class TestPROwnerGateBoundedConcurrency(unittest.TestCase):
    def test_config_resolvers_defaults_and_clamping(self) -> None:
        self.assertEqual(gate.resolve_max_concurrent_prs(env={}), 1)
        self.assertEqual(gate.resolve_max_concurrent_prs(env={gate.MAX_CONCURRENT_PRS_ENV: "4"}), 4)
        self.assertEqual(gate.resolve_max_concurrent_prs(env={gate.MAX_CONCURRENT_PRS_ENV: "99"}), 6)
        self.assertEqual(gate.resolve_max_concurrent_prs(env={gate.MAX_CONCURRENT_PRS_ENV: "0"}), 1)
        self.assertEqual(gate.resolve_max_concurrent_prs(env={gate.MAX_CONCURRENT_PRS_ENV: "bad"}), 1)

        self.assertEqual(gate.resolve_max_in_flight_dispatches(env={}), 2)
        self.assertEqual(gate.resolve_max_in_flight_dispatches(env={gate.MAX_IN_FLIGHT_DISPATCHES_ENV: "10"}), 6)
        self.assertEqual(gate.resolve_max_in_flight_dispatches(env={gate.MAX_IN_FLIGHT_DISPATCHES_ENV: "-1"}), 2)

        self.assertEqual(gate.resolve_submit_stagger_seconds(env={}), 4.0)
        self.assertEqual(gate.resolve_submit_stagger_seconds(env={gate.SUBMIT_STAGGER_SECONDS_ENV: "0"}), 0.0)
        self.assertEqual(gate.resolve_submit_stagger_seconds(env={gate.SUBMIT_STAGGER_SECONDS_ENV: "99.5"}), 30.0)
        self.assertEqual(gate.resolve_submit_stagger_seconds(env={gate.SUBMIT_STAGGER_SECONDS_ENV: "-2"}), 4.0)

        self.assertEqual(gemini_receipts.resolve_gemini_busy_retries({}), 2)
        self.assertEqual(gemini_receipts.resolve_gemini_busy_retries({"AIMBA_GEMINI_BUSY_RETRIES": "9"}), 5)
        self.assertEqual(gemini_receipts.resolve_gemini_busy_retries({"AIMBA_GEMINI_BUSY_RETRIES": "0"}), 0)
        self.assertEqual(gemini_receipts.resolve_gemini_busy_backoff_seconds({}), 15.0)
        self.assertEqual(gemini_receipts.resolve_gemini_busy_backoff_seconds({"AIMBA_GEMINI_BUSY_BACKOFF_SECONDS": "999"}), 120.0)

    def test_p0_3_and_p0_2_real_loopback_503_backoff_receipt_write_and_reverse_verify_reuse(self) -> None:
        """Real loopback HTTP :3393 sim: first 2 calls 503 GEMINI_CLIENTS_BUSY -> 3rd succeeds -> real SQLite + archive -> reverse verify & reuse."""
        state = _FakeGeminiBridgeState(fail_busy_first_n=2)
        srv, url, _ = _start_fake_bridge(state)
        try:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                session_db = td_path / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)

                prompt_b = _make_owner_prompt("B", HEAD_SHA_1)
                sleeps: list[float] = []
                env = {
                    "AIMBA_GEMINI_BRIDGE_URLS": url,
                    "AIMBA_GEMINI_BUSY_RETRIES": "2",
                    "AIMBA_GEMINI_BUSY_BACKOFF_SECONDS": "0.05",
                }
                sid, provider, reply = gemini_receipts.dispatch_gemini_bridge_with_receipt(
                    prompt_b,
                    session_db=session_db,
                    env=env,
                    sleep_fn=lambda s: sleeps.append(s),
                    jitter_fn=lambda lo, hi: 1.0,
                )
                self.assertEqual(provider, "gemini")
                self.assertEqual(state.send_count, 3)
                self.assertEqual(len(sleeps), 2)
                self.assertGreater(sleeps[1], sleeps[0])

                # Reverse-verify using REAL verify_gemini_owner_session_in_receipts
                parsed, reason = ra.parse_owner_approval(
                    reply,
                    expected_owner="B",
                    expected_sha=HEAD_SHA_1,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                    require_eleven_questions=True,
                )
                self.assertIsNotNone(parsed, reason)
                assert parsed is not None
                ok_v, v_reason = gemini_receipts.verify_gemini_owner_session_in_receipts(
                    session_db,
                    sid,
                    HEAD_SHA_1,
                    expected_owner="B",
                    expected_approval=parsed,
                    owner_prompt_matcher=_owner_prompt_matches,
                )
                self.assertTrue(ok_v, v_reason)

                # Reverse-verify inner-track reuse using REAL check_reusable_owner_receipts
                plan = {
                    "repo": "oahcom/AiMemoryBrainArchitecture",
                    "repo_normalized": "oahcom/aimemorybrainarchitecture",
                    "base_sha": BASE_SHA,
                    "head_sha": HEAD_SHA_1,
                    "chief_owner": "A",
                    "prompts": {
                        "owner_B": {"owner": "B", "is_chief_owner": False, "prompt": prompt_b},
                    },
                }
                reusable = pr_preflight_cli.check_reusable_owner_receipts(plan, session_db=session_db)
                self.assertTrue(reusable["owner_B"]["reusable"])
                self.assertEqual(reusable["owner_B"]["session_id"], sid)
                self.assertEqual(reusable["owner_B"]["verdict"], "APPROVE")

                # Verify read-only guarantee when session_db does NOT exist
                missing_db = td_path / "nonexistent" / "work-items.sqlite3"
                reusable_missing = pr_preflight_cli.check_reusable_owner_receipts(plan, session_db=missing_db)
                self.assertFalse(reusable_missing["owner_B"]["reusable"])
                self.assertFalse(missing_db.exists())
                self.assertFalse(missing_db.parent.exists())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p0_3_timeout_504_never_retries(self) -> None:
        """Timeout / 504 must NEVER retry to prevent duplicate submission."""
        state = _FakeGeminiBridgeState(return_timeout_504=True)
        srv, url, _ = _start_fake_bridge(state)
        try:
            with tempfile.TemporaryDirectory() as td:
                session_db = Path(td) / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)
                with self.assertRaisesRegex(RuntimeError, "aborted failover to prevent duplicate submission"):
                    gemini_receipts.dispatch_gemini_bridge_with_receipt(
                        _make_owner_prompt("B", HEAD_SHA_1),
                        session_db=session_db,
                        env={"AIMBA_GEMINI_BRIDGE_URLS": url, "AIMBA_GEMINI_BUSY_RETRIES": "3", "AIMBA_GEMINI_BUSY_BACKOFF_SECONDS": "0.01"},
                    )
                self.assertEqual(state.send_count, 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_guardrail2_ambiguous_503_without_json_errorcode_never_retries_or_fails_over(self) -> None:
        """Guardrail 2 + T2: Ambiguous non-JSON 503 must NEVER retry same node or fail over to healthy node 2."""
        state = _FakeGeminiBridgeState(fail_ambiguous_503=True)
        srv, url, _ = _start_fake_bridge(state)
        state2 = _FakeGeminiBridgeState()
        srv2, url2, _ = _start_fake_bridge(state2)
        try:
            with tempfile.TemporaryDirectory() as td:
                session_db = Path(td) / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)
                with self.assertRaisesRegex(RuntimeError, "non-failover error"):
                    gemini_receipts.dispatch_gemini_bridge_with_receipt(
                        _make_owner_prompt("B", HEAD_SHA_1),
                        session_db=session_db,
                        env={
                            "AIMBA_GEMINI_BRIDGE_URLS": f"{url},{url2}",
                            "AIMBA_GEMINI_BUSY_RETRIES": "3",
                            "AIMBA_GEMINI_BUSY_BACKOFF_SECONDS": "0.01",
                        },
                    )
                self.assertEqual(state.send_count, 1)
                self.assertEqual(state2.send_count, 0)
        finally:
            srv.shutdown()
            srv.server_close()
            srv2.shutdown()
            srv2.server_close()

    def test_p1_1_concurrent_prs_bounded_in_flight_stagger_and_inner_reuse_skip(self) -> None:
        """Real multi-PR concurrency: peak in-flight <= 2, stagger spacing enforced, and cached Owner B skipped while Owner C dispatched."""
        state = _FakeGeminiBridgeState(delay_seconds=1.0)
        srv, url, _ = _start_fake_bridge(state)
        try:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                session_db = td_path / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)
                attempt_state = td_path / "attempts.json"

                # Pre-populate a REAL verified receipt for PR #101 Owner B so it MUST be reused (skipped)
                prompt_101_b = _make_owner_prompt("B", HEAD_SHA_1)
                gemini_receipts.dispatch_gemini_bridge_with_receipt(
                    prompt_101_b,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": url},
                )
                # Reset counters after seeding
                with state.lock:
                    state.send_count = 0
                    state.peak_active_sends = 0
                    state.arrival_times.clear()
                    state.seen_owners.clear()

                # Real child dispatcher script invoking real dispatch_gemini_bridge_with_receipt
                dispatcher_script = td_path / "real_bridge_dispatcher.py"
                dispatcher_script.write_text(
                    "import os, sys\n"
                    "from pathlib import Path\n"
                    f"sys.path.insert(0, {_REPO_ROOT!r})\n"
                    "from scripts.ci.release_train_gemini_receipts import dispatch_gemini_bridge_with_receipt\n"
                    "prompt = sys.stdin.read()\n"
                    "sid, _, reply = dispatch_gemini_bridge_with_receipt(\n"
                    "    prompt, session_db=Path(os.environ['TEST_SESSION_DB']), env=os.environ\n"
                    ")\n"
                    "print(f'verified_conversation_id={sid}', file=sys.stderr)\n"
                    "sys.stdout.write(reply)\n",
                    encoding="utf-8",
                )
                eval_cmd = f"{sys.executable} {dispatcher_script}"

                prs = [
                    _make_pr(101, head_sha=HEAD_SHA_1),
                    _make_pr(102, head_sha=HEAD_SHA_2),
                    _make_pr(103, head_sha=HEAD_SHA_3),
                    _make_pr(104, head_sha=HEAD_SHA_4),
                ]
                prompts_by_pr = {
                    101: {
                        "owner_B": {"owner": "B", "is_chief_owner": False, "prompt": prompt_101_b},
                        "owner_C": {"owner": "C", "is_chief_owner": False, "prompt": _make_owner_prompt("C", HEAD_SHA_1)},
                    },
                    102: {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", HEAD_SHA_2)}},
                    103: {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", HEAD_SHA_3)}},
                    104: {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", HEAD_SHA_4)}},
                }
                orig_run = subprocess.run

                def _fake_subproc_git(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                    if cmd[:2] == ["git", "fetch"]:
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    if cmd[:3] == ["git", "rev-parse", "--verify"]:
                        return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                    if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                        return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                    return orig_run(cmd, **kw)

                def _fake_plan(**kw: Any) -> dict[str, Any]:
                    pr_num = int(kw["pr_number"])
                    return {
                        "repo": kw["repo"],
                        "repo_normalized": kw["repo"].lower(),
                        "base_sha": kw["base_sha"],
                        "head_sha": kw["head_sha"],
                        "chief_owner": "A",
                        "prompts": prompts_by_pr[pr_num],
                    }

                posted: list[tuple[int, str]] = []
                env_patch = {
                    "AIMBA_GEMINI_BRIDGE_URLS": url,
                    "TEST_SESSION_DB": str(session_db),
                }
                with mock.patch.dict(os.environ, env_patch, clear=False), \
                     mock.patch.object(gate.subprocess, "run", side_effect=_fake_subproc_git), \
                     mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan):
                    actions = gate.scan_release_prs_for_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture",
                        active_release_branch="release/2026-12-14",
                        eval_cmd=eval_cmd,
                        repo_root=td_path,
                        attempt_state_path=attempt_state,
                        trusted_logins=["oahcom"],
                        max_prs_per_cycle=4,
                        time_budget_seconds=60,
                        max_concurrent_prs=4,
                        max_in_flight_dispatches=2,
                        submit_stagger_seconds=0.4,
                        session_db=session_db,
                        list_prs_fn=lambda _r, _b: prs,
                        get_comments_fn=lambda _r, _n: [],
                        post_comment_fn=lambda _r, n, body: posted.append((n, body)),
                        rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    )

                self.assertEqual([a.action for a in actions], ["reviewed_run1"] * 4)
                self.assertEqual([a.status for a in actions], ["passed"] * 4)
                # PR #101 had 2 owners (B reused + C dispatched), PRs 102/103/104 had 1 each -> total 4 HTTP sends (NOT 5!)
                self.assertEqual(state.send_count, 4)
                self.assertEqual(state.seen_owners.count("C"), 1)
                # Peak concurrent in-flight strictly <= max_in_flight_dispatches (2)
                self.assertLessEqual(state.peak_active_sends, 2)
                self.assertGreaterEqual(state.peak_active_sends, 2)
                # Stagger gate spaced adjacent launches (at least ~0.2s between 1st and 2nd arrival)
                arrivals = sorted(state.arrival_times)
                self.assertGreaterEqual(arrivals[1] - arrivals[0], 0.15)
                self.assertEqual(len(posted), 4)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_p0_1_transient_exit_5_7_and_503_rollback_and_fail_closed_cap(self) -> None:
        """Real subprocess exit 5, 7, and 503 trigger transient rollback (up to 2), then lock Fail-Closed on 3rd."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            attempt_state = td_path / "attempts.json"
            pr = _make_pr(201, head_sha=HEAD_SHA_1)
            orig_run = subprocess.run

            def _fake_subproc_git(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                return orig_run(cmd, **kw)

            def _fake_plan(**kw: Any) -> dict[str, Any]:
                return {
                    "repo": kw["repo"],
                    "repo_normalized": kw["repo"].lower(),
                    "base_sha": kw["base_sha"],
                    "head_sha": kw["head_sha"],
                    "chief_owner": "A",
                    "prompts": {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", HEAD_SHA_1)}},
                }

            cmds = [
                f"{sys.executable} -c \"import sys; sys.stderr.write('chatgpt_eval_dispatch: Fail-Closed stale baseline digest (4000s > 3600s)\\n'); sys.exit(5)\"",
                f"{sys.executable} -c \"import sys; sys.stderr.write('chatgpt_eval_dispatch: Fail-Closed baseline head_sha invalid/mismatch (111111111111 != 222222222222)\\n'); sys.exit(7)\"",
                f"{sys.executable} -c \"import sys; sys.stderr.write('HTTP 503 Service Unavailable GEMINI_CLIENTS_BUSY\\n'); sys.exit(1)\"",
            ]
            with mock.patch.object(gate.subprocess, "run", side_effect=_fake_subproc_git), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan):
                # Attempt 1 (exit 5): transient -> rolled back (1/2)
                a1 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=cmds[0], repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a1.action, "error")
                raw1 = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertNotIn("oahcom/aimemorybrainarchitecture#201", raw1)

                # Attempt 2 (exit 7): transient -> rolled back (2/2)
                a2 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=cmds[1], repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a2.action, "error")
                raw2 = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertNotIn("oahcom/aimemorybrainarchitecture#201", raw2)

                # Attempt 3 (503): transient rollback cap (2/2) reached -> kept locked Fail-Closed!
                a3 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=cmds[2], repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a3.action, "error")
                raw3 = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertIn("oahcom/aimemorybrainarchitecture#201", raw3)

                # Attempt 4: blocked as attempt_already_recorded (0 AI calls)
                a4 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=cmds[0], repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a4.action, "attempt_already_recorded")

                # Non-transient error (401 Unauthorized) locks immediately on 1st failure (no rollback)
                pr_nt = _make_pr(202, head_sha=HEAD_SHA_2)
                nt_cmd = f"{sys.executable} -c \"import sys; sys.stderr.write('HTTP 401 Unauthorized\\n'); sys.exit(1)\""
                a_nt = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr_nt, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=nt_cmd, repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a_nt.action, "error")
                raw_nt = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertIn("oahcom/aimemorybrainarchitecture#202", raw_nt)

                # Guardrail 1: corrupt exit 7, exit 4/6, OUTCOME_UNKNOWN, 403 auth, 400/404/422, business REJECT never transient
                for bad_res in (
                    {"returncode": 7, "stderr": "chatgpt_eval_dispatch: Fail-Closed baseline head_sha invalid (not_a_sha)"},
                    {"returncode": 7, "stderr": "chatgpt_eval_dispatch: Fail-Closed baseline head_sha invalid/mismatch ( != 222222222222)"},
                    {"returncode": 4, "stderr": "chatgpt_eval_dispatch: Fail-Closed missing/empty baseline digest"},
                    {"returncode": 6, "stderr": "chatgpt_eval_dispatch: Fail-Closed invalid baseline digest JSON"},
                    {"returncode": 1, "stderr": "Dispatcher OUTCOME_UNKNOWN after 2 attempts"},
                    {"returncode": 1, "stderr": "HTTP 403 Forbidden: Resource not accessible by integration"},
                    {"returncode": 1, "stderr": "HTTP 422 Unprocessable Entity"},
                    {"returncode": 0, "verdict": "REQUEST_CHANGES", "stderr": ""},
                ):
                    self.assertFalse(gate._is_transient_dispatch_result(bad_res), f"Should NOT be transient: {bad_res}")

    def test_guardrail3_and_4_stagger_wakes_on_abort_event_and_shared_sigterm_deadline(self) -> None:
        """Guardrail 3 & 4: Stagger gate wakes immediately on abort_event, BoundedSemaphore safe on abort, and SIGTERM-ignoring children share one absolute deadline."""
        # 1) Stagger gate wakes immediately (<0.2s) on abort_event instead of sleeping 10s
        abort_ev = threading.Event()
        stagger = gate._SubmitStaggerGate(10.0)
        stagger.wait_turn(abort_event=abort_ev)  # first caller takes slot 0 immediately
        timer = threading.Timer(0.1, abort_ev.set)
        timer.start()
        t0 = time.monotonic()
        try:
            with self.assertRaises(InterruptedError):
                stagger.wait_turn(abort_event=abort_ev)
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - t0, 1.5)

        # 2) BoundedSemaphore never raises ValueError if aborted before acquiring
        sem = threading.BoundedSemaphore(1)
        sem.acquire()
        try:
            with self.assertRaises(InterruptedError):
                pr_preflight_cli.dispatch_preflight_prompts(
                    {"base_sha": BASE_SHA, "head_sha": HEAD_SHA_1, "chief_owner": "A", "prompts": {"owner_B": {"owner": "B", "prompt": "p"}}},
                    eval_cmd="echo ok",
                    dispatch_semaphore=sem,
                    stop_requested_fn=lambda: True,
                )
        finally:
            sem.release()

        # 3) Two concurrent SIGTERM-ignoring children (each spawning a real sleeping grandchild) share ONE 0.5s deadline
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            attempt_state = td_path / "attempts.json"
            pid_log = td_path / "pids.log"
            stop_flag = threading.Event()
            prs = [_make_pr(311, head_sha=HEAD_SHA_1), _make_pr(312, head_sha=HEAD_SHA_2)]
            child_script = td_path / "stubborn_with_grandchild.py"
            child_script.write_text(
                "import os, signal, subprocess, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'])\n"
                f"with open({str(pid_log)!r}, 'a', encoding='utf-8') as fh:\n"
                "    fh.write(f'{os.getpid()},{gc.pid}\\n')\n"
                "    fh.flush()\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            stubborn_cmd = f"{sys.executable} {child_script}"
            orig_run = subprocess.run

            def _fake_subproc_git(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                return orig_run(cmd, **kw)

            def _fake_plan(**kw: Any) -> dict[str, Any]:
                return {
                    "repo": kw["repo"],
                    "repo_normalized": kw["repo"].lower(),
                    "base_sha": kw["base_sha"],
                    "head_sha": kw["head_sha"],
                    "chief_owner": "A",
                    "prompts": {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", kw["head_sha"])}},
                }

            t_abort = threading.Timer(0.35, stop_flag.set)
            t_abort.start()
            t0 = time.monotonic()
            try:
                with mock.patch.object(gate.subprocess, "run", side_effect=_fake_subproc_git), \
                     mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan):
                    actions = gate.scan_release_prs_for_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture",
                        active_release_branch="release/2026-12-14",
                        eval_cmd=stubborn_cmd,
                        repo_root=td_path,
                        attempt_state_path=attempt_state,
                        trusted_logins=["oahcom"],
                        max_prs_per_cycle=2,
                        time_budget_seconds=60,
                        max_concurrent_prs=2,
                        max_in_flight_dispatches=2,
                        submit_stagger_seconds=0.0,
                        session_db=td_path / "missing.sqlite3",
                        abort_grace_seconds=0.5,
                        list_prs_fn=lambda _r, _b: prs,
                        get_comments_fn=lambda _r, _n: [],
                        post_comment_fn=lambda *_a: None,
                        rerun_pr_gate_fn=lambda *_a, **_k: 0,
                        stop_requested_fn=stop_flag.is_set,
                    )
            finally:
                t_abort.cancel()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 4.5, f"Shared SIGTERM deadline should kill both stubborn process groups promptly, took {elapsed:.2f}s")
            self.assertTrue(all(a.action == "stopped" for a in actions))
            # Verify both child and grandchild PIDs were completely terminated with process group
            self.assertTrue(pid_log.exists(), "Stubborn children should have spawned grandchildren before abort")
            recorded_pids: list[int] = []
            for line in pid_log.read_text(encoding="utf-8").splitlines():
                for tok in line.strip().split(","):
                    if tok.isdigit():
                        recorded_pids.append(int(tok))
            self.assertGreaterEqual(len(recorded_pids), 2)
            deadline_reap = time.monotonic() + 2.0
            for pid in recorded_pids:
                while time.monotonic() < deadline_reap:
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        break
                    except PermissionError:
                        break
                    time.sleep(0.05)
                with self.assertRaises(ProcessLookupError, msg=f"PID {pid} leaked after process-group kill"):
                    os.kill(pid, 0)

    def test_p1_2_abort_event_kills_real_sleeping_subprocesses_promptly_and_rolls_back(self) -> None:
        """Real sleeping child processes are aborted in <3s when stop_requested_fn flips, and attempt state is rolled back."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            attempt_state = td_path / "attempts.json"
            stop_flag = threading.Event()
            prs = [_make_pr(301, head_sha=HEAD_SHA_1), _make_pr(302, head_sha=HEAD_SHA_2)]
            sleep_cmd = f"{sys.executable} -c \"import time; time.sleep(30)\""

            def _fake_subproc_git(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def _fake_plan(**kw: Any) -> dict[str, Any]:
                return {
                    "repo": kw["repo"],
                    "repo_normalized": kw["repo"].lower(),
                    "base_sha": kw["base_sha"],
                    "head_sha": kw["head_sha"],
                    "chief_owner": "A",
                    "prompts": {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", kw["head_sha"])}},
                }

            timer = threading.Timer(0.35, stop_flag.set)
            timer.start()
            t0 = time.monotonic()
            try:
                with mock.patch.object(gate.subprocess, "run", side_effect=_fake_subproc_git), \
                     mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan):
                    actions = gate.scan_release_prs_for_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture",
                        active_release_branch="release/2026-12-14",
                        eval_cmd=sleep_cmd,
                        repo_root=td_path,
                        attempt_state_path=attempt_state,
                        trusted_logins=["oahcom"],
                        max_prs_per_cycle=2,
                        time_budget_seconds=60,
                        max_concurrent_prs=2,
                        max_in_flight_dispatches=2,
                        submit_stagger_seconds=0.0,
                        session_db=td_path / "missing.sqlite3",
                        list_prs_fn=lambda _r, _b: prs,
                        get_comments_fn=lambda _r, _n: [],
                        post_comment_fn=lambda *_a: None,
                        rerun_pr_gate_fn=lambda *_a, **_k: 0,
                        stop_requested_fn=stop_flag.is_set,
                    )
            finally:
                timer.cancel()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 4.5, f"Expected prompt abort <4.5s, took {elapsed:.2f}s")
            self.assertTrue(all(a.action == "stopped" for a in actions))
            if attempt_state.exists():
                raw = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertNotIn("oahcom/aimemorybrainarchitecture#301", raw)
                self.assertNotIn("oahcom/aimemorybrainarchitecture#302", raw)

    def test_p1_2_github_write_serialization_and_429_retry_and_hard_cycle_deadline(self) -> None:
        """GitHub writes serialize under lock, retry bounded on 429, and cycle deadline enforces hard timeout on real subprocess."""
        # 1) Serialization + 429 retry
        active = 0
        peak = 0
        lock = threading.Lock()
        attempts_by_pr: dict[str, int] = {}
        sleeps: list[float] = []

        def _fake_gh_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                pr_key = cmd[2]
                attempts_by_pr[pr_key] = attempts_by_pr.get(pr_key, 0) + 1
                n = attempts_by_pr[pr_key]
            try:
                time.sleep(0.05)
                if pr_key == "501" and n <= 2:
                    return subprocess.CompletedProcess(cmd, 1, "", "HTTP 429 Too Many Requests: secondary rate limit")
                return subprocess.CompletedProcess(cmd, 0, "ok", "")
            finally:
                with lock:
                    active -= 1

        results: list[int] = []
        threads = [
            threading.Thread(
                target=lambda num=n: results.append(
                    gate._run_github_write_with_retry(
                        ["gh", "pr", str(num)],
                        max_retries=2,
                        base_delay_seconds=0.01,
                        sleep_fn=sleeps.append,
                        run_fn=_fake_gh_run,
                    ).returncode
                )
            )
            for n in (501, 502, 503)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(peak, 1)
        self.assertEqual(results, [0, 0, 0])
        self.assertEqual(attempts_by_pr["501"], 3)
        self.assertEqual(len(sleeps), 2)

        # Guardrail 5: Permission/auth 403 must NEVER retry, while rate-limit 403 (X-RateLimit-Remaining: 0) DOES retry
        auth_calls = 0
        def _auth_403(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal auth_calls
            auth_calls += 1
            return subprocess.CompletedProcess(cmd, 1, "", "HTTP 403 Forbidden: Resource not accessible by integration")

        res_auth = gate._run_github_write_with_retry(["gh", "pr", "comment"], max_retries=2, base_delay_seconds=0.01, sleep_fn=lambda _s: None, run_fn=_auth_403)
        self.assertEqual(res_auth.returncode, 1)
        self.assertEqual(auth_calls, 1)

        rl403_calls = 0
        def _rl_403(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal rl403_calls
            rl403_calls += 1
            if rl403_calls == 1:
                return subprocess.CompletedProcess(cmd, 1, "", "HTTP 403: X-RateLimit-Remaining: 0, Retry-After: 5")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        res_rl = gate._run_github_write_with_retry(["gh", "pr", "comment"], max_retries=2, base_delay_seconds=0.01, sleep_fn=lambda _s: None, run_fn=_rl_403)
        self.assertEqual(res_rl.returncode, 0)
        self.assertEqual(rl403_calls, 2)

        # 2) Hard cycle deadline truncates a slow real subprocess (10s sleep killed by ~1.2s cycle budget)
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            attempt_state = td_path / "attempts.json"
            pr = _make_pr(401, head_sha=HEAD_SHA_1)
            sleep_cmd = f"{sys.executable} -c \"import time; time.sleep(10)\""

            def _fake_subproc_git(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def _fake_plan(**kw: Any) -> dict[str, Any]:
                return {
                    "repo": kw["repo"],
                    "repo_normalized": kw["repo"].lower(),
                    "base_sha": kw["base_sha"],
                    "head_sha": kw["head_sha"],
                    "chief_owner": "A",
                    "prompts": {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", HEAD_SHA_1)}},
                }

            t0 = time.monotonic()
            with mock.patch.object(gate.subprocess, "run", side_effect=_fake_subproc_git), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan):
                actions = gate.scan_release_prs_for_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    active_release_branch="release/2026-12-14",
                    eval_cmd=sleep_cmd,
                    repo_root=td_path,
                    attempt_state_path=attempt_state,
                    trusted_logins=["oahcom"],
                    max_prs_per_cycle=2,
                    time_budget_seconds=1.2,
                    max_concurrent_prs=1,
                    session_db=td_path / "missing.sqlite3",
                    list_prs_fn=lambda _r, _b: [pr],
                    get_comments_fn=lambda _r, _n: [],
                    post_comment_fn=lambda *_a: None,
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 4.0, f"Expected cycle deadline truncation <4s, took {elapsed:.2f}s")
            self.assertEqual(len(actions), 1)
            self.assertEqual(actions[0].action, "error")
            # TimeoutExpired is transient -> attempt reservation rolled back cleanly
            raw = json.loads(attempt_state.read_text(encoding="utf-8"))
            self.assertNotIn("oahcom/aimemorybrainarchitecture#401", raw)

    def test_t1_mixed_multi_owner_failure_never_rolls_back_regardless_of_order(self) -> None:
        """T1: Multi-owner mixed failures (REQUEST_CHANGES+503 in either order, 503+401, UNKNOWN+503) never roll back."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            attempt_state = td_path / "attempts.json"

            def _fake_subproc_git(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def _fake_plan(**kw: Any) -> dict[str, Any]:
                return {
                    "repo": kw["repo"], "repo_normalized": kw["repo"].lower(),
                    "base_sha": kw["base_sha"], "head_sha": kw["head_sha"], "chief_owner": "A",
                    "prompts": {
                        "owner_A": {"owner": "A", "is_chief_owner": True, "prompt": _make_owner_prompt("A", kw["head_sha"])},
                        "owner_B": {"owner": "B", "is_chief_owner": False, "prompt": _make_owner_prompt("B", kw["head_sha"])},
                    },
                }

            reject_res = {"returncode": 0, "validation_ok": True, "verdict": "REJECT", "summary": "Missing tests"}
            req_changes_res = {"returncode": 0, "validation_ok": True, "verdict": "REQUEST_CHANGES", "summary": "Missing tests"}
            transient_503 = {"returncode": 1, "validation_ok": False, "stderr": "HTTP 503 Service Unavailable GEMINI_CLIENTS_BUSY"}
            non_transient_401 = {"returncode": 1, "validation_ok": False, "stderr": "HTTP 401 Unauthorized"}
            unknown_res = {"returncode": 0, "validation_ok": True, "verdict": "UNKNOWN", "validation_reason": "bad verdict"}

            cases = [
                (601, HEAD_SHA_1, {"owner_A": reject_res, "owner_B": transient_503}, "error"),
                (602, HEAD_SHA_2, {"owner_B": transient_503, "owner_A": reject_res}, "error"),
                (603, HEAD_SHA_3, {"owner_A": req_changes_res, "owner_B": transient_503}, "protocol_bug"),
                (604, HEAD_SHA_4, {"owner_B": transient_503, "owner_A": req_changes_res}, "protocol_bug"),
                (605, HEAD_SHA_1, {"owner_B": transient_503, "owner_C": non_transient_401}, "error"),
                (606, HEAD_SHA_2, {"owner_B": transient_503, "owner_A": unknown_res}, "protocol_bug"),
            ]
            with mock.patch.object(gate.subprocess, "run", side_effect=_fake_subproc_git), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan):
                for pr_num, sha, dispatch_out, expected_action in cases:
                    with mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts", return_value=dispatch_out):
                        act = gate.evaluate_pr_owner_gate(
                            "oahcom/AiMemoryBrainArchitecture",
                            _make_pr(pr_num, head_sha=sha),
                            comments=[],
                            trusted_logins=frozenset({"oahcom"}),
                            eval_cmd="echo ok",
                            repo_root=td_path,
                            attempt_state_path=attempt_state,
                            session_db=td_path / "missing.sqlite3",
                        )
                    self.assertEqual(act.action, expected_action, f"PR #{pr_num} unexpected action")
                    raw = json.loads(attempt_state.read_text(encoding="utf-8"))
                    self.assertIn(f"oahcom/aimemorybrainarchitecture#{pr_num}", raw, f"PR #{pr_num} MUST NOT roll back")

    def test_t2_first_dispatch_5s_budget_floor_and_abort_event_interrupts_503_backoff(self) -> None:
        """T2: First dispatch enforces 5s budget floor (no wall-clock overshoot) and abort_event wakes 503 backoff immediately."""
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)

            # 1) First dispatch with <5s remaining wall-clock budget aborts before calling send_fn
            t_vals = iter([0.0, (gemini_receipts.MAX_GEMINI_FAILOVER_BUDGET_MS / 1000.0) - 3.0])
            send_calls: list[int] = []
            with self.assertRaisesRegex(RuntimeError, "budget .* exhausted"):
                gemini_receipts.dispatch_gemini_bridge_with_receipt(
                    _make_owner_prompt("B", HEAD_SHA_1),
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"},
                    probe_fn=lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                    send_fn=lambda *_a, **kw: (send_calls.append(int(kw["timeout_ms"])), {"ok": True, "reply": "x"})[1],
                    clock_fn=lambda: next(t_vals),
                )
            self.assertEqual(send_calls, [])

            # 2) abort_event interrupts 30s 503 busy backoff immediately (<2s)
            state = _FakeGeminiBridgeState(fail_busy_first_n=5)
            srv, url, _ = _start_fake_bridge(state)
            abort_ev = threading.Event()
            timer = threading.Timer(0.15, abort_ev.set)
            try:
                timer.start()
                t0 = time.monotonic()
                with self.assertRaises(InterruptedError):
                    gemini_receipts.dispatch_gemini_bridge_with_receipt(
                        _make_owner_prompt("B", HEAD_SHA_1),
                        session_db=session_db,
                        env={
                            "AIMBA_GEMINI_BRIDGE_URLS": url,
                            "AIMBA_GEMINI_BUSY_RETRIES": "2",
                            "AIMBA_GEMINI_BUSY_BACKOFF_SECONDS": "30",
                        },
                        abort_event=abort_ev,
                    )
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertEqual(state.send_count, 1)
            finally:
                timer.cancel()
                srv.shutdown()
                srv.server_close()

    def test_t3_concurrent_pr_exception_isolation_does_not_abort_siblings(self) -> None:
        """T3: Ordinary Exception in PR 1 get_comments_fn must NOT trigger abort_ctrl or kill sibling PR 2."""
        prs = [_make_pr(701, head_sha=HEAD_SHA_1), _make_pr(702, head_sha=HEAD_SHA_2)]
        posted: list[int] = []
        pr2_saw_stop = False

        def _get_comments(_repo: str, pr_num: int) -> list[dict[str, Any]]:
            if pr_num == 701:
                raise RuntimeError("simulated transient comments API error")
            return []

        def _review(_repo: str, pr: dict[str, Any], *, stop_requested_fn: Any = None, **_kw: Any) -> gate.OwnerReviewOutcome:
            nonlocal pr2_saw_stop
            time.sleep(0.15)
            if stop_requested_fn is not None and stop_requested_fn():
                pr2_saw_stop = True
                raise InterruptedError("sibling aborted")
            return gate.OwnerReviewOutcome(status="passed", summary=f"ok #{pr['number']}")

        actions = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-14",
            eval_cmd="echo ok",
            trusted_logins=["oahcom"],
            max_prs_per_cycle=2,
            time_budget_seconds=30,
            max_concurrent_prs=2,
            max_in_flight_dispatches=2,
            submit_stagger_seconds=0.0,
            list_prs_fn=lambda _r, _b: prs,
            get_comments_fn=_get_comments,
            run_owner_review_fn=_review,
            post_comment_fn=lambda _r, n, _b: posted.append(n),
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
        )
        self.assertFalse(pr2_saw_stop)
        by_pr = {a.pr_number: a for a in actions}
        self.assertEqual(by_pr[701].action, "error")
        self.assertEqual(by_pr[702].action, "reviewed_run1")
        self.assertEqual(by_pr[702].status, "passed")
        self.assertEqual(posted, [702])

    def test_t4_default_post_comment_releases_lock_during_429_backoff_and_honors_abort(self) -> None:
        """T4: _default_post_pr_comment releases _GITHUB_WRITE_LOCK during 429 backoff; queued write aborts on abort_event."""
        # 1) End-to-end via _prepare_github_write_fn + _default_post_pr_comment: PR 2 completes while PR 1 is in 429 backoff
        pr1_in_backoff = threading.Event()
        events: list[str] = []
        pr1_attempts = 0

        def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal pr1_attempts
            pr_id = cmd[3]
            if pr_id == "801":
                pr1_attempts += 1
                if pr1_attempts == 1:
                    events.append("801_429")
                    pr1_in_backoff.set()
                    return subprocess.CompletedProcess(cmd, 1, "", "HTTP 429 Too Many Requests")
                events.append("801_ok")
                return subprocess.CompletedProcess(cmd, 0, "ok", "")
            events.append("802_ok")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        abort_ev = threading.Event()
        wrapped_post = gate._prepare_github_write_fn(gate._default_post_pr_comment, abort_event=abort_ev, serialize_custom=True)
        orig_retry = gate._run_github_write_with_retry

        def _fast_retry(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            kwargs.setdefault("base_delay_seconds", 0.5)
            return orig_retry(*args, **kwargs)

        with mock.patch.object(gate.subprocess, "run", side_effect=_fake_run), \
             mock.patch.object(gate, "_run_github_write_with_retry", side_effect=_fast_retry):
            t1 = threading.Thread(target=wrapped_post, args=("oahcom/repo", 801, "body1"))
            t1.start()
            self.assertTrue(pr1_in_backoff.wait(timeout=2.0))
            time.sleep(0.05)  # allow thread 1 to exit lock and enter abort_ev.wait(0.5)
            t2 = threading.Thread(target=wrapped_post, args=("oahcom/repo", 802, "body2"))
            t2.start()
            t2.join(timeout=2.0)
            t1.join(timeout=3.0)
        self.assertEqual(events, ["801_429", "802_ok", "801_ok"])

        # 2) Queued write waiting on _GITHUB_WRITE_LOCK aborts immediately when abort_event is set before lock release
        abort_ev2 = threading.Event()
        in_lock = threading.Event()
        release_lock = threading.Event()
        t2_called_run = False
        t2_exc: list[BaseException] = []

        def _blocking_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal t2_called_run
            if cmd[3] == "803":
                in_lock.set()
                release_lock.wait(timeout=2.0)
            else:
                t2_called_run = True
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        def _run_queued() -> None:
            try:
                gate._run_github_write_with_retry(
                    ["gh", "pr", "comment", "804"], run_fn=_blocking_run, abort_event=abort_ev2,
                )
            except BaseException as exc:
                t2_exc.append(exc)

        h1 = threading.Thread(
            target=gate._run_github_write_with_retry,
            args=(["gh", "pr", "comment", "803"],),
            kwargs={"run_fn": _blocking_run},
        )
        h1.start()
        self.assertTrue(in_lock.wait(timeout=2.0))
        h2 = threading.Thread(target=_run_queued)
        h2.start()
        time.sleep(0.05)  # h2 now blocked waiting for _GITHUB_WRITE_LOCK
        abort_ev2.set()
        release_lock.set()
        h1.join(timeout=2.0)
        h2.join(timeout=2.0)
        self.assertFalse(t2_called_run)
        self.assertEqual(len(t2_exc), 1)
        self.assertIsInstance(t2_exc[0], InterruptedError)

    def test_t5_is_transient_dispatch_result_rejects_rc0_and_bare_numbers_and_checks_stdout_for_drift(self) -> None:
        """T5: rc==0 with validation_ok=False (even with stderr 503/429) and bare line 503/#429 are NEVER transient."""
        for non_transient in (
            {"returncode": 0, "validation_ok": False, "stderr": "HTTP 503 Service Unavailable GEMINI_CLIENTS_BUSY"},
            {"returncode": 0, "validation_ok": False, "stderr": "HTTP 429 Too Many Requests"},
            {"returncode": 1, "validation_ok": False, "stderr": "SyntaxError at line 503 in module.py"},
            {"returncode": 1, "validation_ok": False, "stderr": "Check failed on PR #429"},
        ):
            self.assertFalse(gate._is_transient_dispatch_result(non_transient), f"Should NOT be transient: {non_transient}")
        # Benign exit 5/7 drift printed on stdout is still recognized as transient
        self.assertTrue(
            gate._is_transient_dispatch_result(
                {"returncode": 5, "stdout": "chatgpt_eval_dispatch: Fail-Closed stale baseline digest (4000s > 3600s)", "stderr": ""}
            )
        )
        self.assertTrue(
            gate._is_transient_dispatch_result(
                {"returncode": 7, "stdout": "baseline head_sha invalid/mismatch (111111111111 != 222222222222)", "stderr": ""}
            )
        )

    def test_t7_prep_phase_cycle_deadline_truncation_and_full_reuse_fast_path(self) -> None:
        """T7: Prep commands honor cycle_deadline timeout; full-reuse non-Chief Owners pass even with low remaining budget."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            pr = _make_pr(901, head_sha=HEAD_SHA_1)

            # 1) Prep phase truncates git fetch timeout to remaining cycle_deadline and raises TimeoutError if expired
            seen_timeouts: list[float] = []

            def _capture_fetch(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    seen_timeouts.append(float(kw["timeout"]))
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(gate.subprocess, "run", side_effect=_capture_fetch):
                with self.assertRaises(TimeoutError):
                    gate._default_run_owner_review(
                        "oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=td_path,
                        cycle_deadline=10.0, clock_fn=lambda: 10.5,
                    )
            self.assertEqual(seen_timeouts, [])

            # 2) Full-reuse Owner fast-path: remaining_budget (1.0s) < min_dispatch_budget_seconds (5.0s) still succeeds with 0 AI calls
            state = _FakeGeminiBridgeState()
            srv, url, _ = _start_fake_bridge(state)
            try:
                session_db = td_path / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)
                prompt_b = _make_owner_prompt("B", HEAD_SHA_1)
                gemini_receipts.dispatch_gemini_bridge_with_receipt(
                    prompt_b, session_db=session_db, env={"AIMBA_GEMINI_BRIDGE_URLS": url},
                )
                with state.lock:
                    state.send_count = 0

                def _fake_plan(**kw: Any) -> dict[str, Any]:
                    return {
                        "repo": kw["repo"], "repo_normalized": kw["repo"].lower(),
                        "base_sha": kw["base_sha"], "head_sha": kw["head_sha"], "chief_owner": "A",
                        "prompts": {"owner_B": {"owner": "B", "is_chief_owner": False, "prompt": prompt_b}},
                    }

                with mock.patch.object(gate.subprocess, "run", side_effect=_capture_fetch), \
                     mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan):
                    outcome = gate._default_run_owner_review(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr,
                        eval_cmd="false",  # must NOT be executed because Owner B is reused!
                        repo_root=td_path,
                        session_db=session_db,
                        cycle_deadline=101.0,
                        min_dispatch_budget_seconds=5.0,
                        clock_fn=lambda: 100.0,  # only 1.0s remaining (< 5.0s floor), still passes via full reuse!
                    )
                self.assertEqual(outcome.status, "passed")
                self.assertEqual(outcome.verdict, "APPROVE")
                self.assertEqual(state.send_count, 0)
                self.assertTrue(seen_timeouts and seen_timeouts[-1] <= 1.0)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_r2_01_outcome_status_verdict_and_classification_must_match_strictly(self) -> None:
        """R2-01: Any status/verdict/verdict_classification mismatch MUST raise OwnerReviewProtocolBugError."""
        gate._validate_outcome_for_receipt(
            gate.OwnerReviewOutcome(status="passed", verdict="APPROVE"), 911, HEAD_SHA_1
        )
        gate._validate_outcome_for_receipt(
            gate.OwnerReviewOutcome(status="changes_requested", verdict="REJECT"), 911, HEAD_SHA_1
        )
        mismatches = (
            gate.OwnerReviewOutcome(status="passed", verdict="REJECT"),
            gate.OwnerReviewOutcome(status="changes_requested", verdict="APPROVE"),
            gate.OwnerReviewOutcome(status="passed", verdict="APPROVE", verdict_classification="business_reject"),
            gate.OwnerReviewOutcome(status="changes_requested", verdict="REJECT", verdict_classification="approved"),
        )
        for bad in mismatches:
            with self.assertRaises(gate.OwnerReviewProtocolBugError) as ctx:
                gate._validate_outcome_for_receipt(bad, 911, HEAD_SHA_1)
            self.assertEqual(ctx.exception.bug_code, "outcome_verdict_mismatch")

    def test_r2_02_build_preflight_plan_propagates_deadline_to_all_internal_git_subprocesses(self) -> None:
        """R2-02: build_preflight_plan enforces deadline_monotonic across git diff/show and truncates git fetch."""
        minimal_cfg = {
            "schema_version": 1,
            "chief_owner": "A",
            "owners": {
                "A": {"role": "Chief", "is_chief_owner": True, "prompt_path": "prompts/A.md", "path_prefixes": []},
                "B": {"role": "Mod B", "is_chief_owner": False, "prompt_path": "prompts/B.md", "path_prefixes": ["src/"]},
            },
        }
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # 1) Already-expired deadline raises TimeoutError immediately without spawning git
            with mock.patch.object(owner_scope.subprocess, "run") as m_scope, \
                 mock.patch.object(ra.subprocess, "run") as m_ra:
                with self.assertRaises(TimeoutError):
                    pr_preflight_cli.build_preflight_plan(
                        repo="oahcom/AiMemoryBrainArchitecture",
                        repo_root=td_path,
                        pr_number=912,
                        base_sha=BASE_SHA,
                        head_sha=HEAD_SHA_1,
                        changed_files=["src/app.py"],
                        layer="2",
                        config=minimal_cfg,
                        deadline_monotonic=50.0,
                        clock_fn=lambda: 50.1,
                    )
                m_scope.assert_not_called()
                m_ra.assert_not_called()

            # 2) Tight remaining budget (2.5s) truncates timeouts on git diff --raw and git show
            raw_diff_z = f":100644 100644 {'2' * 40} {'3' * 40} M\x00src/app.py\x00"
            diff_timeouts: list[float] = []
            show_timeouts: list[float] = []

            def _fake_git_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if "diff" in cmd:
                    diff_timeouts.append(float(kw["timeout"]))
                    return subprocess.CompletedProcess(cmd, 0, raw_diff_z, "")
                if "show" in cmd:
                    show_timeouts.append(float(kw["timeout"]))
                    return subprocess.CompletedProcess(cmd, 0, "Owner B baseline prompt", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with mock.patch.object(subprocess, "run", side_effect=_fake_git_run):
                plan = pr_preflight_cli.build_preflight_plan(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    repo_root=td_path,
                    pr_number=912,
                    base_sha=BASE_SHA,
                    head_sha=HEAD_SHA_1,
                    changed_files=["src/app.py"],
                    layer="2",
                    config=minimal_cfg,
                    deadline_monotonic=102.5,
                    clock_fn=lambda: 100.0,
                )
            self.assertIn("owner_B", plan["prompts"])
            self.assertIsNotNone(plan["prompts"]["owner_B"]["domain_scope_fingerprint"])
            self.assertTrue(diff_timeouts and all(0.0 < t <= 2.5 for t in diff_timeouts))
            self.assertTrue(show_timeouts and all(0.0 < t <= 2.5 for t in show_timeouts))

            # 3) Subprocess TimeoutExpired inside git diff --raw converts to TimeoutError under deadline
            with mock.patch.object(
                owner_scope.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(cmd=["git", "diff"], timeout=1.0),
            ):
                with self.assertRaises(TimeoutError):
                    pr_preflight_cli.build_preflight_plan(
                        repo="oahcom/AiMemoryBrainArchitecture",
                        repo_root=td_path,
                        pr_number=912,
                        base_sha=BASE_SHA,
                        head_sha=HEAD_SHA_1,
                        changed_files=["src/app.py"],
                        layer="2",
                        config=minimal_cfg,
                        deadline_monotonic=101.0,
                        clock_fn=lambda: 100.0,
                    )

            # 4) _default_run_owner_review passes cycle_deadline into build_preflight_plan and truncates git fetch
            fetch_timeouts: list[float] = []
            plan_deadlines: list[float | None] = []

            def _capture_gate_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    fetch_timeouts.append(float(kw["timeout"]))
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                if cmd[:3] == ["git", "rev-parse", "--verify"]:
                    return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
                if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}]]), "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def _spy_plan(**kw: Any) -> dict[str, Any]:
                plan_deadlines.append(kw.get("deadline_monotonic"))
                return {"repo": kw["repo"], "prompts": {}}

            with mock.patch.object(gate.subprocess, "run", side_effect=_capture_gate_run), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_spy_plan):
                outcome = gate._default_run_owner_review(
                    "oahcom/AiMemoryBrainArchitecture",
                    _make_pr(912, head_sha=HEAD_SHA_1),
                    eval_cmd="echo ok",
                    repo_root=td_path,
                    cycle_deadline=102.5,
                    clock_fn=lambda: 100.0,
                )
            self.assertEqual(outcome.status, "passed")
            self.assertEqual(plan_deadlines, [102.5])
            self.assertTrue(fetch_timeouts and all(0.0 < t <= 2.5 for t in fetch_timeouts))

    def test_r2_03_truncated_nested_json_and_forged_503_fail_closed_no_retry_no_failover(self) -> None:
        """R2-03: >4KB truncated nested JSON and forged 503 strings fail closed (no retry, no failover)."""
        def _mk_503(body_bytes: bytes) -> urllib.error.HTTPError:
            return urllib.error.HTTPError(
                url="http://127.0.0.1:3391/send",
                code=503,
                msg="Service Unavailable",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(body_bytes),
            )

        nested_over_4kb = (
            '{"error": {"code": "GEMINI_CLIENTS_BUSY"}, "padding": "' + ("x" * 5000) + '"}'
        ).encode("utf-8")
        top_level_over_4kb = (
            '{"errorCode": "GEMINI_CLIENTS_BUSY", "padding": "' + ("y" * 5000) + '"}'
        ).encode("utf-8")
        nested_small = b'{"error": {"code": "GEMINI_CLIENTS_BUSY"}}'
        forged_text = b"503 Service Unavailable GEMINI_CLIENTS_BUSY"

        for payload in (nested_over_4kb, top_level_over_4kb, nested_small, forged_text):
            err = _mk_503(payload)
            self.assertFalse(gemini_receipts._is_gemini_clients_busy_error(err))
            self.assertFalse(gemini_receipts._is_safe_failover_exception(err))

        # Valid small top-level JSON still recognized as GEMINI_CLIENTS_BUSY
        valid_err = _mk_503(b'{"ok":false,"errorCode":"GEMINI_CLIENTS_BUSY","error":"busy"}')
        self.assertTrue(gemini_receipts._is_gemini_clients_busy_error(valid_err))

        # End-to-end dispatch: 2 healthy nodes, node 1 returns truncated nested JSON 503 -> 1 call only (no retry/failover)
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            for bad_body in (nested_over_4kb, forged_text):
                seen_urls: list[str] = []

                def _send_bad(url: str, **kw: Any) -> dict[str, Any]:
                    seen_urls.append(url)
                    raise _mk_503(bad_body)

                with self.assertRaises(RuntimeError) as ctx:
                    gemini_receipts.dispatch_gemini_bridge_with_receipt(
                        "test prompt",
                        session_db=session_db,
                        env={
                            "AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392",
                            "AIMBA_GEMINI_BUSY_RETRIES": "3",
                            "AIMBA_GEMINI_BUSY_BACKOFF_SECONDS": "0",
                        },
                        probe_fn=lambda u: {"ok": True, "url": u, "instanceId": u},
                        send_fn=_send_bad,
                    )
                self.assertIn("non-failover error", str(ctx.exception))
                self.assertEqual(len(seen_urls), 1)

    def test_r2_04_gemini_socket_timeout_strictly_bounded_by_failover_deadline(self) -> None:
        """R2-04: Underlying HTTP socket timeout MUST NOT overshoot failover_deadline by +30s."""
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)

            # Simulate clock advancing so only 8.0s remain before failover_deadline
            budget_sec = gemini_receipts.MAX_GEMINI_FAILOVER_BUDGET_MS / 1000.0
            ticks = iter([1000.0, 1000.0 + budget_sec - 8.0, 1000.0 + budget_sec - 8.0])
            observed_timeouts: list[float] = []

            class _FakeResp:
                status = 200
                def __enter__(self) -> "_FakeResp":
                    return self
                def __exit__(self, *args: Any) -> None:
                    return None
                def read(self) -> bytes:
                    return json.dumps({"ok": True, "reply": "AIMBA_RELEASE_APPROVAL:\nverdict: APPROVE"}).encode("utf-8")

            class _FakeOpener:
                def open(self, req: Any, timeout: float | None = None) -> _FakeResp:
                    observed_timeouts.append(float(timeout))  # type: ignore[arg-type]
                    return _FakeResp()

            with mock.patch.object(gemini_receipts, "_no_proxy_opener", return_value=_FakeOpener()):
                gemini_receipts.dispatch_gemini_bridge_with_receipt(
                    "test prompt",
                    session_db=session_db,
                    env={
                        "AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391",
                        "AIMBA_GEMINI_TIMEOUT_MS": "120000",
                    },
                    probe_fn=lambda u: {"ok": True, "url": u, "instanceId": u},
                    clock_fn=lambda: next(ticks),
                )
            self.assertEqual(len(observed_timeouts), 1)
            self.assertLessEqual(observed_timeouts[0], 8.0)
            self.assertGreater(observed_timeouts[0], 0.0)

            # When remaining budget is ample, +30s headroom over timeout_ms is preserved
            observed_timeouts.clear()
            with mock.patch.object(gemini_receipts, "_no_proxy_opener", return_value=_FakeOpener()):
                gemini_receipts.post_gemini_bridge_send(
                    "http://127.0.0.1:3391",
                    prompt="test prompt",
                    timeout_ms=60_000,
                    socket_timeout_seconds=500.0,
                )
            self.assertEqual(observed_timeouts, [90.0])


if __name__ == "__main__":
    unittest.main()
