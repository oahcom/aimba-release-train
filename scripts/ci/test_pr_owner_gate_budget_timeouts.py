#!/usr/bin/env python3
"""Tests for PR Owner Gate budget timeouts, prep-phase deadline classification, and transient error regexes."""
from __future__ import annotations

import contextlib
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import pr_preflight_cli
from scripts.ci import release_train_gemini_receipts as gemini_receipts
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci.test_pr_owner_gate_bounded_concurrency import (
    HEAD_SHA_1,
    HEAD_SHA_2,
    MAIN_SHA,
    _FakeGeminiBridgeState,
    _build_valid_11q_approval,
    _make_owner_prompt,
    _make_pr,
    _start_fake_bridge,
)


class TestPROwnerGateBudgetTimeouts(unittest.TestCase):
    def test_p1_2_github_write_serialization_and_429_retry_and_hard_cycle_deadline(self) -> None:
        """GitHub writes serialize under lock, retry bounded on 429, and cycle deadline enforces hard timeout on real subprocess."""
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

        auth_calls = 0

        def _auth_403(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal auth_calls
            auth_calls += 1
            return subprocess.CompletedProcess(cmd, 1, "", "HTTP 403 Forbidden: Resource not accessible by integration")

        res_auth = gate._run_github_write_with_retry(
            ["gh", "pr", "comment"], max_retries=2, base_delay_seconds=0.01, sleep_fn=lambda _s: None, run_fn=_auth_403
        )
        self.assertEqual(res_auth.returncode, 1)
        self.assertEqual(auth_calls, 1)

        rl403_calls = 0

        def _rl_403(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal rl403_calls
            rl403_calls += 1
            if rl403_calls == 1:
                return subprocess.CompletedProcess(cmd, 1, "", "HTTP 403: X-RateLimit-Remaining: 0, Retry-After: 5")
            return subprocess.CompletedProcess(cmd, 0, "ok", "")

        res_rl = gate._run_github_write_with_retry(
            ["gh", "pr", "comment"], max_retries=2, base_delay_seconds=0.01, sleep_fn=lambda _s: None, run_fn=_rl_403
        )
        self.assertEqual(res_rl.returncode, 0)
        self.assertEqual(rl403_calls, 2)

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
                    "repo": kw["repo"], "repo_normalized": kw["repo"].lower(),
                    "base_sha": kw["base_sha"], "head_sha": kw["head_sha"], "chief_owner": "A",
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
            raw = json.loads(attempt_state.read_text(encoding="utf-8"))
            self.assertNotIn("oahcom/aimemorybrainarchitecture#401", raw)

    def test_p2_01_slow_drip_http_response_aborts_at_wall_clock_deadline_without_failover(self) -> None:
        """P2-01: Real loopback slow-drip 200 OK (0.15s/chunk over 1.5s) aborts at wall-clock deadline with 0 retries/failover."""
        counts = {"primary": 0}
        lock = threading.Lock()
        full_body = json.dumps({"ok": True, "reply": "X" * 200, "conversationId": "c-slow"}).encode("utf-8")

        class _SlowDripHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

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
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                gemini_receipts.post_gemini_bridge_send(
                    primary_url, prompt="ping", timeout_ms=5000, socket_timeout_seconds=5.0, deadline_monotonic=t0 + 0.45,
                )
            self.assertLess(time.monotonic() - t0, 1.0)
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

    def test_r5_p1_new_01_consecutive_low_budget_cycles_never_lock_pr_and_later_cycle_succeeds(self) -> None:
        """R5 P1-NEW-01: Pre-dispatch low cycle budget MUST release attempt without consuming _transient_rollbacks,
        while true in-flight TransientOwnerReviewError remains capped at MAX_TRANSIENT_RETRIES=1 (fail-closed)."""
        repo = "oahcom/AiMemoryBrainArchitecture"
        trusted = frozenset({"oahcom"})
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            attempt_state = td_path / "pr_owner_gate_attempts.json"
            dispatch_calls: list[int] = []
            posted_comments: list[tuple[int, str]] = []
            removed_labels: list[int] = []

            def _fake_subprocess_run(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=f"{MAIN_SHA}\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            def _fake_plan(**kw: object) -> dict[str, object]:
                pr_num = int(kw["pr_number"])
                return {
                    "repo": kw["repo"], "repo_normalized": str(kw["repo"]).lower(),
                    "base_sha": kw["base_sha"], "head_sha": kw["head_sha"], "chief_owner": "A",
                    "prompts": {"owner_A": {"owner": "A", "is_chief_owner": True, "prompt": _make_owner_prompt("A", HEAD_SHA_1)}},
                    "pr_number": pr_num,
                }

            def _fake_dispatch(plan: dict[str, object], **_kw: object) -> dict[str, dict[str, object]]:
                dispatch_calls.append(int(plan.get("pr_number") or 0))
                return {
                    "owner_A": {
                        "returncode": 0, "stdout": _build_valid_11q_approval("A", HEAD_SHA_1), "stderr": "",
                        "validation_ok": True, "verdict": "APPROVE", "summary": "approved",
                    }
                }

            pr1 = _make_pr(9501, head_sha=HEAD_SHA_1)
            pr1_key = f"{repo.lower()}#9501"
            with mock.patch.object(gate, "managed_repo_lock", side_effect=lambda *_a, **_k: contextlib.nullcontext()), \
                 mock.patch.object(gate.subprocess, "run", side_effect=_fake_subprocess_run), \
                 mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "src/a.py"}]), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan), \
                 mock.patch.object(pr_preflight_cli, "check_reusable_owner_receipts", return_value={}), \
                 mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts", side_effect=_fake_dispatch):
                for base_t in (100.0, 200.0):
                    act = gate.evaluate_pr_owner_gate(
                        repo, pr1, comments=[], trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                        attempt_state_path=attempt_state,
                        post_comment_fn=lambda _r, n, body: posted_comments.append((n, body)),
                        rerun_pr_gate_fn=lambda *_a, **_k: 0,
                        cycle_deadline=base_t + 2.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda t=base_t: t,
                    )
                    self.assertEqual(act.action, "error")
                    self.assertIn("below safe floor", act.detail)
                    self.assertEqual(dispatch_calls, [])
                    raw_state = json.loads(attempt_state.read_text(encoding="utf-8"))
                    self.assertNotIn(pr1_key, raw_state)
                    self.assertEqual(raw_state.get("_transient_rollbacks", {}), {})

                act3 = gate.evaluate_pr_owner_gate(
                    repo, pr1, comments=[], trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                    attempt_state_path=attempt_state,
                    post_comment_fn=lambda _r, n, body: posted_comments.append((n, body)),
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    cycle_deadline=360.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda: 300.0,
                )
                self.assertEqual(act3.action, "reviewed_run1")
                self.assertEqual(act3.status, "passed")
                self.assertEqual(dispatch_calls, [9501])
                self.assertEqual(len(posted_comments), 1)

                pr2 = _make_pr(9502, head_sha=HEAD_SHA_1)
                pr2["labels"] = [{"name": gate.RETRY_LABEL}]
                pr2_key = f"{repo.lower()}#9502"
                run1_receipt = [{
                    "user": {"login": "oahcom"}, "created_at": "2026-12-14T00:00:00Z",
                    "body": f"<!-- aimba-owner-gate: run=1/2 head={HEAD_SHA_1} status=changes_requested -->\nneeds fix",
                }]
                for base_t in (400.0, 500.0):
                    act_r2 = gate.evaluate_pr_owner_gate(
                        repo, pr2, comments=run1_receipt, trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                        attempt_state_path=attempt_state,
                        post_comment_fn=lambda _r, n, body: posted_comments.append((n, body)),
                        rerun_pr_gate_fn=lambda *_a, **_k: 0,
                        remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                        cycle_deadline=base_t + 2.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda t=base_t: t,
                    )
                    self.assertEqual(act_r2.action, "error")
                    self.assertEqual(removed_labels, [])
                    raw_state = json.loads(attempt_state.read_text(encoding="utf-8"))
                    self.assertNotIn(pr2_key, raw_state)
                    self.assertEqual(raw_state.get("_transient_rollbacks", {}), {})

                act_r2_3 = gate.evaluate_pr_owner_gate(
                    repo, pr2, comments=run1_receipt, trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                    attempt_state_path=attempt_state,
                    post_comment_fn=lambda _r, n, body: posted_comments.append((n, body)),
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                    cycle_deadline=660.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda: 600.0,
                )
                self.assertEqual(act_r2_3.action, "reviewed_run2")
                self.assertEqual(act_r2_3.status, "passed")
                self.assertEqual(removed_labels, [9502])

            pr3 = _make_pr(9503, head_sha=HEAD_SHA_2)
            pr3_key = f"{repo.lower()}#9503"
            rb_key = f"{pr3_key}:1:{HEAD_SHA_2.lower()}"

            def _always_transient(*_a: object, **_k: object) -> gate.OwnerReviewOutcome:
                raise gate.TransientOwnerReviewError("503 service unavailable")

            act_t1 = gate.evaluate_pr_owner_gate(
                repo, pr3, comments=[], trusted_logins=trusted, attempt_state_path=attempt_state,
                run_owner_review_fn=_always_transient, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
            self.assertEqual(act_t1.action, "error")
            raw_t1 = json.loads(attempt_state.read_text(encoding="utf-8"))
            self.assertNotIn(pr3_key, raw_t1)
            self.assertEqual(raw_t1.get("_transient_rollbacks", {}).get(rb_key), 1)

            act_t2 = gate.evaluate_pr_owner_gate(
                repo, pr3, comments=[], trusted_logins=trusted, attempt_state_path=attempt_state,
                run_owner_review_fn=_always_transient, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
            self.assertEqual(act_t2.action, "error")
            raw_t2 = json.loads(attempt_state.read_text(encoding="utf-8"))
            self.assertIn(pr3_key, raw_t2)

            act_t3 = gate.evaluate_pr_owner_gate(
                repo, pr3, comments=[], trusted_logins=trusted, attempt_state_path=attempt_state,
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
            self.assertEqual(act_t3.action, "attempt_already_recorded")

    def test_r6_p1_partial_multi_owner_dispatch_budget_exhaustion_consumes_transient_quota(self) -> None:
        """R6 P1-R6-01 & P2-R6-01: partial live dispatch converts budget exhaustion to plain TimeoutError; prep deadline stays PreDispatchBudgetExhaustedError."""
        repo, trusted = "oahcom/AiMemoryBrainArchitecture", frozenset({"oahcom"})
        with tempfile.TemporaryDirectory() as td:
            td_path, attempt_state = Path(td), Path(td) / "pr_owner_gate_attempts.json"
            now, dispatched, removed_labels = [100.0], [], []

            def _mk_plan(**kw: Any) -> dict[str, Any]:
                return {
                    "repo": kw["repo"], "repo_normalized": str(kw["repo"]).lower(),
                    "base_sha": kw["base_sha"], "head_sha": kw["head_sha"], "chief_owner": "A",
                    "prompts": {f"owner_{o}": {"owner": o, "is_chief_owner": o == "A", "prompt": _make_owner_prompt(o, HEAD_SHA_1)} for o in ("A", "B", "C")},
                }

            def _subproc(cmd: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
                if cmd and cmd[0] == "git":
                    return subprocess.CompletedProcess(cmd, 0, stdout=f"{MAIN_SHA}\n", stderr="")
                p = str(kw.get("input") or "")
                oid = "A" if "Owner A" in p else ("B" if "Owner B" in p else "C")
                dispatched.append(oid)
                now[0] += 58.0
                return subprocess.CompletedProcess(cmd, 0, stdout=_build_valid_11q_approval(oid, HEAD_SHA_1), stderr="")

            with mock.patch.object(pr_preflight_cli.subprocess, "run", side_effect=_subproc):
                with self.assertRaises(TimeoutError) as ctx_p:
                    pr_preflight_cli.dispatch_preflight_prompts(
                        _mk_plan(repo=repo, base_sha=MAIN_SHA, head_sha=HEAD_SHA_1),
                        eval_cmd="echo ok", deadline_monotonic=160.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda: now[0],
                    )
            self.assertNotIsInstance(ctx_p.exception, pr_preflight_cli.PreDispatchBudgetExhaustedError)
            self.assertEqual(dispatched, ["A"])
            with self.assertRaises(pr_preflight_cli.PreDispatchBudgetExhaustedError) as ctx_prep:
                pr_preflight_cli.build_preflight_plan(
                    repo=repo, repo_root=td_path, pr_number=9600, base_sha="main", head_sha="HEAD",
                    changed_files=["src/a.py"], deadline_monotonic=10.0, clock_fn=lambda: 20.0,
                )
            self.assertIsInstance(ctx_prep.exception, TimeoutError)
            pr1, pr2 = _make_pr(9601, head_sha=HEAD_SHA_1), _make_pr(9602, head_sha=HEAD_SHA_1)
            pr2["labels"] = [{"name": gate.RETRY_LABEL}]
            r1_rcpt = [{"user": {"login": "oahcom"}, "created_at": "2026-12-14T00:00:00Z", "body": f"<!-- aimba-owner-gate: run=1/2 head={HEAD_SHA_1} status=changes_requested -->\nfix"}]
            with mock.patch.object(gate, "managed_repo_lock", side_effect=lambda *_a, **_k: contextlib.nullcontext()), \
                 mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "src/a.py"}]), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_mk_plan), \
                 mock.patch.object(pr_preflight_cli, "check_reusable_owner_receipts", return_value={}), \
                 mock.patch.object(subprocess, "run", side_effect=_subproc):
                for pr_obj, run_no, comments in ((pr1, 1, []), (pr2, 2, r1_rcpt)):
                    dispatched.clear()
                    pr_key = f"{repo.lower()}#{pr_obj['number']}"
                    rb_key = f"{pr_key}:{run_no}:{HEAD_SHA_1.lower()}"
                    for cycle in (1, 2):
                        now[0] = 200.0 * cycle
                        act = gate.evaluate_pr_owner_gate(
                            repo, pr_obj, comments=comments, trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                            attempt_state_path=attempt_state, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
                            remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                            cycle_deadline=now[0] + 60.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda: now[0],
                        )
                        self.assertEqual(act.action, "error")
                        raw = json.loads(attempt_state.read_text(encoding="utf-8"))
                        self.assertEqual(raw.get("_transient_rollbacks", {}).get(rb_key), 1)
                        self.assertEqual(pr_key in raw, cycle == 2)
                    self.assertEqual(dispatched, ["A", "A"])
                    self.assertEqual(removed_labels, [9602] if run_no == 2 else [])
                    act3 = gate.evaluate_pr_owner_gate(
                        repo, pr_obj, comments=comments, trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                        attempt_state_path=attempt_state, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    )
                    self.assertEqual(act3.action, "attempt_already_recorded")

    def test_p2_audit_02_prep_git_fetch_timeout_at_cycle_deadline_preserves_transient_quota(self) -> None:
        """P2-AUDIT-02: Real subprocess.TimeoutExpired during prep git fetch when cycle_deadline is reached
        must wrap as PreDispatchBudgetExhaustedError, release reservation across 2 consecutive cycles with
        _transient_rollbacks=0, and allow a later healthy cycle to succeed."""
        repo, trusted = "oahcom/AiMemoryBrainArchitecture", frozenset({"oahcom"})
        with tempfile.TemporaryDirectory() as td:
            td_path, attempt_state = Path(td), Path(td) / "pr_owner_gate_attempts.json"
            pr = _make_pr(9701, head_sha=HEAD_SHA_1)
            pr_key = f"{repo.lower()}#9701"
            now = [100.0]
            dispatch_calls: list[int] = []

            def _fetch_timeout_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    # Advance clock past cycle_deadline and raise real subprocess.TimeoutExpired
                    now[0] += float(kw.get("timeout") or 1.0) + 0.1
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=float(kw.get("timeout") or 1.0))
                return subprocess.CompletedProcess(cmd, 0, stdout=f"{MAIN_SHA}\n", stderr="")

            with mock.patch.object(gate, "managed_repo_lock", side_effect=lambda *_a, **_k: contextlib.nullcontext()), \
                 mock.patch.object(gate.subprocess, "run", side_effect=_fetch_timeout_run), \
                 mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts", side_effect=lambda *_a, **_k: dispatch_calls.append(1)):
                for cycle in (1, 2):
                    now[0] = 100.0 * cycle
                    act = gate.evaluate_pr_owner_gate(
                        repo, pr, comments=[], trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                        attempt_state_path=attempt_state, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
                        cycle_deadline=now[0] + 3.0, min_dispatch_budget_seconds=1.0, clock_fn=lambda: now[0],
                    )
                    self.assertEqual(act.action, "error")
                    self.assertIn("cycle deadline reached during owner review preparation", act.detail)
                    raw = json.loads(attempt_state.read_text(encoding="utf-8"))
                    self.assertNotIn(pr_key, raw, f"Cycle {cycle} must release reservation")
                    self.assertEqual(raw.get("_transient_rollbacks", {}), {}, f"Cycle {cycle} must keep _transient_rollbacks=0")
            self.assertEqual(dispatch_calls, [])

            # Cycle 3 succeeds without being locked out
            act3 = gate.evaluate_pr_owner_gate(
                repo, pr, comments=[], trusted_logins=trusted, attempt_state_path=attempt_state,
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
            self.assertEqual(act3.action, "reviewed_run1")
            self.assertEqual(act3.status, "passed")

    def test_p2_audit_02_prep_build_preflight_plan_timeout_at_cycle_deadline_preserves_transient_quota(self) -> None:
        """P2-AUDIT-02: TimeoutError raised inside build_preflight_plan (e.g., git show/git diff --raw)
        when cycle_deadline is exhausted must wrap as PreDispatchBudgetExhaustedError with _transient_rollbacks=0."""
        repo, trusted = "oahcom/AiMemoryBrainArchitecture", frozenset({"oahcom"})
        with tempfile.TemporaryDirectory() as td:
            td_path, attempt_state = Path(td), Path(td) / "pr_owner_gate_attempts.json"
            pr = _make_pr(9702, head_sha=HEAD_SHA_1)
            pr_key = f"{repo.lower()}#9702"
            now = [500.0]

            def _ok_git_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=f"{MAIN_SHA}\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            def _plan_timeout(**kw: Any) -> dict[str, Any]:
                dl = kw.get("deadline_monotonic")
                if dl is not None:
                    now[0] = float(dl) + 0.05
                raise TimeoutError("git diff --raw timed out at deadline_monotonic")

            with mock.patch.object(gate, "managed_repo_lock", side_effect=lambda *_a, **_k: contextlib.nullcontext()), \
                 mock.patch.object(gate.subprocess, "run", side_effect=_ok_git_run), \
                 mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "src/a.py"}]), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_plan_timeout):
                for cycle in (1, 2):
                    now[0] = 500.0 * cycle
                    act = gate.evaluate_pr_owner_gate(
                        repo, pr, comments=[], trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                        attempt_state_path=attempt_state, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
                        cycle_deadline=now[0] + 10.0, min_dispatch_budget_seconds=1.0, clock_fn=lambda: now[0],
                    )
                    self.assertEqual(act.action, "error")
                    self.assertIn("cycle deadline reached during owner review preparation", act.detail)
                    raw = json.loads(attempt_state.read_text(encoding="utf-8"))
                    self.assertNotIn(pr_key, raw)
                    self.assertEqual(raw.get("_transient_rollbacks", {}), {})

    def test_p2_audit_02_independent_prep_timeout_before_cycle_deadline_consumes_quota_and_fail_closes(self) -> None:
        """P2-AUDIT-02: Independent prep TimeoutExpired / TimeoutError when cycle_deadline is NOT reached
        must keep original timeout semantics, consume _transient_rollbacks, and fail-close after cap."""
        repo, trusted = "oahcom/AiMemoryBrainArchitecture", frozenset({"oahcom"})
        with tempfile.TemporaryDirectory() as td:
            td_path, attempt_state = Path(td), Path(td) / "pr_owner_gate_attempts.json"

            # Case 1: Independent git fetch TimeoutExpired while cycle_deadline is far in the future (+120s >= 60s)
            pr_fetch = _make_pr(9703, head_sha=HEAD_SHA_1)
            key_fetch = f"{repo.lower()}#9703"
            rb_fetch = f"{key_fetch}:1:{HEAD_SHA_1.lower()}"

            def _independent_fetch_timeout(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "fetch"]:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=float(kw.get("timeout") or 60.0))
                return subprocess.CompletedProcess(cmd, 0, stdout=f"{MAIN_SHA}\n", stderr="")

            with mock.patch.object(gate, "managed_repo_lock", side_effect=lambda *_a, **_k: contextlib.nullcontext()), \
                 mock.patch.object(gate.subprocess, "run", side_effect=_independent_fetch_timeout):
                act1 = gate.evaluate_pr_owner_gate(
                    repo, pr_fetch, comments=[], trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                    attempt_state_path=attempt_state, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    cycle_deadline=220.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda: 100.0,
                )
                self.assertEqual(act1.action, "error")
                raw1 = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertNotIn(key_fetch, raw1)
                self.assertEqual(raw1.get("_transient_rollbacks", {}).get(rb_fetch), 1)

                act2 = gate.evaluate_pr_owner_gate(
                    repo, pr_fetch, comments=[], trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                    attempt_state_path=attempt_state, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    cycle_deadline=220.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda: 100.0,
                )
                self.assertEqual(act2.action, "error")
                raw2 = json.loads(attempt_state.read_text(encoding="utf-8"))
                self.assertIn(key_fetch, raw2, "2nd independent prep timeout must remain fail-closed")

            act3 = gate.evaluate_pr_owner_gate(
                repo, pr_fetch, comments=[], trusted_logins=trusted, attempt_state_path=attempt_state,
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
            self.assertEqual(act3.action, "attempt_already_recorded")

            # Case 2: Independent build_preflight_plan TimeoutError while cycle_deadline is NOT reached
            pr_plan = _make_pr(9704, head_sha=HEAD_SHA_2)
            key_plan = f"{repo.lower()}#9704"
            rb_plan = f"{key_plan}:1:{HEAD_SHA_2.lower()}"

            def _ok_git_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=f"{MAIN_SHA}\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(gate, "managed_repo_lock", side_effect=lambda *_a, **_k: contextlib.nullcontext()), \
                 mock.patch.object(gate.subprocess, "run", side_effect=_ok_git_run), \
                 mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "src/a.py"}]), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=TimeoutError("git show hung independently")):
                for cycle in (1, 2):
                    act_p = gate.evaluate_pr_owner_gate(
                        repo, pr_plan, comments=[], trusted_logins=trusted, eval_cmd="echo ok", repo_root=td_path,
                        attempt_state_path=attempt_state, post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a, **_k: 0,
                        cycle_deadline=500.0, min_dispatch_budget_seconds=5.0, clock_fn=lambda: 100.0,
                    )
                    self.assertEqual(act_p.action, "error")
                    raw_p = json.loads(attempt_state.read_text(encoding="utf-8"))
                    self.assertEqual(raw_p.get("_transient_rollbacks", {}).get(rb_plan), 1)
                    self.assertEqual(key_plan in raw_p, cycle == 2)

    def test_p2_audit_04_transient_dispatch_error_regex_requires_http_status_context(self) -> None:
        """P2-AUDIT-04: _TRANSIENT_DISPATCH_ERROR_RE matches real HTTP/status transient codes and rejects bare numbers."""
        positive_cases = (
            "gh: HTTP 503",
            "HTTP/2 429 rate exceeded",
            "HTTP Error 502: Bad Gateway",
            "status 429 from upstream",
            "status code: 502",
            "status_code=504",
            "status-code: 408",
            "503 Service Unavailable",
            "429 Too Many Requests",
            "502 Bad Gateway",
            "504 Gateway Timeout",
            "408 Request Timeout",
            "fatal: unable to access: The requested URL returned error: 503",
        )
        for text in positive_cases:
            with self.subTest(positive=text):
                self.assertIsNotNone(gate._TRANSIENT_DISPATCH_ERROR_RE.search(text))
                with mock.patch.object(
                    gate.subprocess, "run", return_value=subprocess.CompletedProcess(["gh"], 1, "", text)
                ):
                    with self.assertRaises(gate.TransientOwnerReviewError):
                        gate._gh_json(["api", "repos/o/r"])

        negative_cases = (
            "PR #503 failed validation",
            "syntax error at line 429 in main.py",
            "issue 502 not found",
            "exit code 504 on local script",
            "commit 408 rejected by branch protection",
        )
        for text in negative_cases:
            with self.subTest(negative=text):
                self.assertIsNone(gate._TRANSIENT_DISPATCH_ERROR_RE.search(text))
                with mock.patch.object(
                    gate.subprocess, "run", return_value=subprocess.CompletedProcess(["gh"], 1, "", text)
                ):
                    with self.assertRaises(RuntimeError) as ctx:
                        gate._gh_json(["api", "repos/o/r"])
                    self.assertNotIsInstance(ctx.exception, gate.TransientOwnerReviewError)


if __name__ == "__main__":
    unittest.main()
