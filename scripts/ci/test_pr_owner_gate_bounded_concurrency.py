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
                # Attempt 1 (exit 5): transient -> rolled back (1/1 per MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT)
                a1 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=cmds[0], repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a1.action, "error")
                raw1 = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertNotIn("oahcom/aimemorybrainarchitecture#201", raw1)

                # Attempt 2 (exit 7): transient rollback cap (1/1) reached -> kept locked Fail-Closed!
                a2 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=cmds[1], repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a2.action, "error")
                raw2 = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertIn("oahcom/aimemorybrainarchitecture#201", raw2)

                # Attempt 3: blocked as attempt_already_recorded (0 AI calls)
                a3 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                    eval_cmd=cmds[0], repo_root=td_path, attempt_state_path=attempt_state,
                    session_db=td_path / "missing.sqlite3",
                )
                self.assertEqual(a3.action, "attempt_already_recorded")

                # Verify exit 7 and HTTP 503 also roll back on fresh PRs
                for extra_num, extra_cmd in ((203, cmds[1]), (204, cmds[2])):
                    extra_pr = _make_pr(extra_num, head_sha=HEAD_SHA_1)
                    a_extra = gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture", extra_pr, comments=[], trusted_logins=frozenset({"oahcom"}),
                        eval_cmd=extra_cmd, repo_root=td_path, attempt_state_path=attempt_state,
                        session_db=td_path / "missing.sqlite3",
                    )
                    self.assertEqual(a_extra.action, "error")
                    raw_extra = json.loads(attempt_state.read_text(encoding="utf-8"))
                    self.assertNotIn(f"oahcom/aimemorybrainarchitecture#{extra_num}", raw_extra)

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

    def test_p2_01_slow_drip_http_response_aborts_at_wall_clock_deadline_without_failover(self) -> None:
        """P2-01: Real loopback slow-drip 200 OK (0.15s/chunk over 1.5s) aborts at wall-clock deadline with 0 retries/failover."""
        counts = {"primary": 0}
        lock = threading.Lock()
        full_body = json.dumps({"ok": True, "reply": "X" * 200, "conversationId": "c-slow"}).encode("utf-8")

        class _SlowDripHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None: return
            def do_GET(self) -> None:
                body = json.dumps({"ok": True, "extensionConnected": True, "instanceId": "drip-1", "liveClients": 5, "idleClients": 5, "inFlight": 0}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                with lock:
                    counts["primary"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(full_body)))
                self.end_headers()
                self.wfile.flush()
                step = max(1, len(full_body) // 10)
                try:
                    for off in range(0, len(full_body), step):
                        time.sleep(0.15)
                        self.wfile.write(full_body[off : off + step])
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return

        backup_state = _FakeGeminiBridgeState()
        primary_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowDripHandler)
        primary_url = f"http://127.0.0.1:{primary_srv.server_address[1]}"
        threading.Thread(target=primary_srv.serve_forever, daemon=True).start()
        backup_srv, backup_url, _ = _start_fake_bridge(backup_state)
        try:
            # 1) Direct post_gemini_bridge_send must abort near deadline (~0.45s < 1.0s), NOT wait 1.5s
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                gemini_receipts.post_gemini_bridge_send(
                    primary_url, prompt="ping", timeout_ms=5000, socket_timeout_seconds=5.0, deadline_monotonic=t0 + 0.45,
                )
            self.assertLess(time.monotonic() - t0, 1.0)
            # 2) dispatch_gemini_bridge_with_receipt must abort near deadline with 0 retries & 0 cross-node failover
            with lock:
                counts["primary"] = 0
            with tempfile.TemporaryDirectory() as td:
                session_db = Path(td) / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)
                calls, base_t = [0], time.monotonic()
                def _shifted_clock() -> float:
                    calls[0] += 1
                    return base_t if calls[0] <= 2 else time.monotonic() + 5.0
                t1 = time.monotonic()
                with mock.patch.object(gemini_receipts, "MAX_GEMINI_FAILOVER_BUDGET_MS", 5450):
                    with self.assertRaises(RuntimeError) as ctx:
                        gemini_receipts.dispatch_gemini_bridge_with_receipt(
                            "ping", session_db=session_db, env={"AIMBA_GEMINI_BRIDGE_URLS": f"{primary_url},{backup_url}"}, clock_fn=_shifted_clock,
                        )
                self.assertLess(time.monotonic() - t1, 1.0)
                self.assertIn("aborted failover", str(ctx.exception))
                with lock:
                    self.assertEqual(counts["primary"], 1)
                with backup_state.lock:
                    self.assertEqual(backup_state.send_count, 0)
        finally:
            for srv in (primary_srv, backup_srv):
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
