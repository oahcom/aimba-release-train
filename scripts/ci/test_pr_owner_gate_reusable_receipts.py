#!/usr/bin/env python3
"""Split tests for PR Owner Gate failure isolation, cycle truncation, and receipt reuse."""
from __future__ import annotations

import contextlib
import io
import json
import os
import http.server
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(_REPO_ROOT)

from scripts.ci import pr_preflight_cli
from scripts.ci import release_approval as ra
from scripts.ci import release_train_gemini_receipts as gemini_receipts
from scripts.ci import release_train_owner_scope as owner_scope
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci.test_pr_owner_gate_bounded_concurrency import (
    BASE_SHA,
    HEAD_SHA_1,
    HEAD_SHA_2,
    HEAD_SHA_3,
    HEAD_SHA_4,
    MAIN_SHA,
    _FakeGeminiBridgeState,
    _build_valid_11q_approval,
    _make_owner_prompt,
    _make_pr,
    _start_fake_bridge,
)


class TestPROwnerGateReusableReceipts(unittest.TestCase):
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
            t_rem8 = 1000.0 + budget_sec - 8.0
            ticks = iter([1000.0])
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
                    clock_fn=lambda: next(ticks, t_rem8),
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

    def test_r4_p1_01_outcome_unknown_and_rc124_classification_matrix(self) -> None:
        """R4 P1-01: Consistent OUTCOME_UNKNOWN & rc==124 classification without self-contradiction."""
        # Unexhausted OUTCOME_UNKNOWN (main PR #244 contract) and rc==124 timeout are transient.
        for transient_res in (
            {"returncode": 0, "validation_ok": False, "validation_reason": "OUTCOME_UNKNOWN"},
            {"returncode": 124, "stderr": "OUTCOME_UNKNOWN: bridge poll timed out"},
            {"returncode": 124, "stderr": "timed out after 300s"},
            {"returncode": 1, "stderr": "OUTCOME_UNKNOWN: poll interrupted"},
        ):
            self.assertTrue(gate._is_transient_dispatch_result(transient_res), f"Expected transient: {transient_res}")

        # Exhausted inner OUTCOME_UNKNOWN retries, fatal auth/protocol bugs, and rc==0 non-OUTCOME_UNKNOWN are Fail-Closed.
        for non_transient_res in (
            {"returncode": 0, "validation_ok": False, "validation_reason": "OUTCOME_UNKNOWN", "stderr": "HTTP 401 Unauthorized"},
            {"returncode": 0, "validation_ok": False, "validation_reason": "Dispatcher OUTCOME_UNKNOWN after 2 attempts"},
            {"returncode": 0, "validation_ok": False, "validation_reason": "invalid_verdict"},
            {"returncode": 124, "stderr": "HTTP 401 Unauthorized"},
            {"returncode": 124, "stderr": "Dispatcher OUTCOME_UNKNOWN after 2 attempts"},
            {"returncode": 1, "stderr": "Dispatcher OUTCOME_UNKNOWN after 2 attempts"},
            {"returncode": 1, "stderr": "so-mcp dispatch failed after 3 attempt(s) due to OUTCOME_UNKNOWN"},
        ):
            self.assertFalse(gate._is_transient_dispatch_result(non_transient_res), f"Expected non-transient: {non_transient_res}")

        # End-to-end _default_run_owner_review honors the same contract: unexhausted -> TransientOwnerReviewError, fatal/protocol -> ProtocolBugError.
        pr = _make_pr(9401, head_sha=HEAD_SHA_1)
        ok_proc = types.SimpleNamespace(returncode=0, stdout=f"{MAIN_SHA}\n", stderr="")
        fake_plan = {"prompts": {"owner_A": {"owner": "A", "prompt": "review"}}}
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            with mock.patch.object(gate, "managed_repo_lock", return_value=contextlib.nullcontext()), \
                 mock.patch.object(gate, "build_github_git_env", return_value={}), \
                 mock.patch.object(gate.subprocess, "run", return_value=ok_proc), \
                 mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "src/a.py"}]), \
                 mock.patch.object(gate.pr_preflight_cli, "build_preflight_plan", return_value=fake_plan):
                with mock.patch.object(gate.pr_preflight_cli, "dispatch_preflight_prompts", return_value={"owner_A": {"returncode": 0, "validation_ok": False, "validation_reason": "OUTCOME_UNKNOWN"}}):
                    with self.assertRaises(gate.TransientOwnerReviewError):
                        gate._default_run_owner_review("oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=td_path)
                with mock.patch.object(gate.pr_preflight_cli, "dispatch_preflight_prompts", return_value={"owner_A": {"returncode": 0, "validation_ok": False, "validation_reason": "OUTCOME_UNKNOWN", "stderr": "HTTP 401 Unauthorized"}}):
                    with self.assertRaises(gate.OwnerReviewProtocolBugError):
                        gate._default_run_owner_review("oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=td_path)

    def test_r4_p2_01_slow_drip_http_503_error_body_aborts_at_wall_clock_deadline(self) -> None:
        """R4 P2-01: Slow-drip HTTP 503 error body MUST abort at deadline_monotonic over real loopback."""
        stop_drip = threading.Event()

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                if length:
                    self.rfile.read(length)
                if self.path == "/fast503/send":
                    body = b'{"ok":false,"errorCode":"GEMINI_CLIENTS_BUSY"}'
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(503)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "500")
                self.end_headers()
                for _ in range(60):
                    if stop_drip.is_set():
                        break
                    try:
                        self.wfile.write(b"x")
                        self.wfile.flush()
                    except OSError:
                        break
                    time.sleep(0.05)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError):
                gemini_receipts.post_gemini_bridge_send(
                    f"http://127.0.0.1:{port}",
                    prompt="slow 503 test",
                    timeout_ms=5000,
                    deadline_monotonic=t0 + 0.35,
                )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.2, f"Slow-drip HTTP 503 error body overshot deadline: {elapsed:.2f}s")

            # Fast HTTP 503 still raises HTTPError with cached body intact for failover classification.
            with self.assertRaises(urllib.error.HTTPError) as ctx_503:
                gemini_receipts.post_gemini_bridge_send(
                    f"http://127.0.0.1:{port}/fast503",
                    prompt="fast 503 test",
                    timeout_ms=5000,
                    deadline_monotonic=time.monotonic() + 2.0,
                )
            self.assertTrue(gemini_receipts._is_gemini_clients_busy_error(ctx_503.exception))
        finally:
            stop_drip.set()
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def test_r4_p2_02_set_response_socket_timeout_fail_closed_when_fp_present(self) -> None:
        """R4 P2-02: _set_response_socket_timeout MUST Fail-Closed with TimeoutError if fp exists but socket timeout fails."""
        # 1) Valid socket -> True
        seen: list[float] = []
        ok_sock = types.SimpleNamespace(settimeout=lambda v: seen.append(v))
        ok_resp = types.SimpleNamespace(fp=types.SimpleNamespace(raw=types.SimpleNamespace(_sock=ok_sock)))
        self.assertTrue(gemini_receipts._set_response_socket_timeout(ok_resp, 1.5))
        self.assertEqual(seen, [1.5])

        # 2) fp present, _sock.settimeout raises OSError -> Fail-Closed TimeoutError & never calls read()
        read_called: list[int] = []
        def _bad_settimeout(_v: float) -> None:
            raise OSError("bad file descriptor")
        bad_sock_resp = types.SimpleNamespace(
            fp=types.SimpleNamespace(raw=types.SimpleNamespace(_sock=types.SimpleNamespace(settimeout=_bad_settimeout))),
            read=lambda *_a: (read_called.append(1), b"never")[1],
            close=lambda: None,
        )
        with self.assertRaises(TimeoutError):
            gemini_receipts._set_response_socket_timeout(bad_sock_resp, 1.0)
        with self.assertRaises(TimeoutError):
            gemini_receipts._read_response_with_deadline(bad_sock_resp, deadline_monotonic=time.monotonic() + 5.0, clock_fn=time.monotonic)
        self.assertEqual(read_called, [])

        # 3) fp present, missing _sock -> Fail-Closed TimeoutError & never calls read()
        no_sock_resp = types.SimpleNamespace(
            fp=object(),
            read=lambda *_a: (read_called.append(2), b"never")[1],
            close=lambda: None,
        )
        with self.assertRaises(TimeoutError):
            gemini_receipts._set_response_socket_timeout(no_sock_resp, 1.0)
        with self.assertRaises(TimeoutError):
            gemini_receipts._read_response_with_deadline(no_sock_resp, deadline_monotonic=time.monotonic() + 5.0, clock_fn=time.monotonic)
        self.assertEqual(read_called, [])

        # 4) Pure in-memory test fake without fp -> returns False and allows read
        mem_resp = types.SimpleNamespace(read=lambda: b"ok", close=lambda: None)
        self.assertFalse(gemini_receipts._set_response_socket_timeout(mem_resp, 1.0))
        self.assertEqual(
            gemini_receipts._read_response_with_deadline(mem_resp, deadline_monotonic=time.monotonic() + 5.0, clock_fn=time.monotonic),
            b"ok",
        )

    def test_r4_p2_03_concurrent_path_rechecks_admission_budget_after_get_comments(self) -> None:
        """R4 P2-03: Concurrent scan re-checks cycle_deadline after get_comments_fn and never reserves an attempt."""
        with tempfile.TemporaryDirectory() as td:
            attempt_state = Path(td) / "pr_owner_gate_attempts.json"
            now = [1000.0]
            comment_fetches: list[int] = []
            review_calls: list[int] = []
            stderr_buf = io.StringIO()

            def _slow_comments(_repo: str, _pr_num: int) -> list[dict[str, object]]:
                comment_fetches.append(_pr_num)
                now[0] = 1015.0  # crosses cycle_deadline (1000.0 + 10.0)
                return []

            with mock.patch("sys.stderr", stderr_buf):
                actions = gate.scan_release_prs_for_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    active_release_branch="release/2026-12-14",
                    trusted_logins=["oahcom"],
                    max_prs_per_cycle=4,
                    max_concurrent_prs=2,
                    time_budget_seconds=10.0,
                    submit_stagger_seconds=0.0,
                    clock_fn=lambda: now[0],
                    attempt_state_path=attempt_state,
                    list_prs_fn=lambda _r, _b: [_make_pr(9403, head_sha=HEAD_SHA_1)],
                    get_comments_fn=_slow_comments,
                    run_owner_review_fn=lambda _r, pr, **_k: (review_calls.append(int(pr["number"])), gate.OwnerReviewOutcome("passed", "ok"))[1],
                    post_comment_fn=lambda *_a: None,
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                )
            self.assertEqual(comment_fetches, [9403])
            self.assertEqual(review_calls, [])
            self.assertEqual(actions, [])
            self.assertFalse(attempt_state.exists(), "Attempt state must NOT be reserved when admission budget expires after comment fetch")
            self.assertIn("time_budget_reached=True", stderr_buf.getvalue())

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
                # Cycle 1 & Cycle 2 (Run 1): remaining budget 2.0s <= floor 5.0s -> PreDispatchBudgetExhaustedError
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
                    self.assertNotIn(pr1_key, raw_state, "No residual reservation allowed after pre-dispatch budget skip")
                    self.assertEqual(raw_state.get("_transient_rollbacks", {}), {}, "_transient_rollbacks must remain 0")

                # Cycle 3 (Run 1): sufficient budget -> succeeds without being locked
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

                # Run 2 path: 2 consecutive low-budget cycles preserve retry label & _transient_rollbacks=0, Cycle 3 passes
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
                    self.assertEqual(removed_labels, [], "Retry label must be preserved on pre-dispatch budget skip")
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

            # True in-flight TransientOwnerReviewError still obeys MAX_TRANSIENT_RETRIES=1 and fail-closes on 2nd error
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
            self.assertIn(pr3_key, raw_t2, "2nd real transient failure must remain fail-closed")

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
            _mk_plan = lambda **kw: {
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
                now[0] += 58.0  # owner_A consumes budget -> owner_B hits floor (2s <= 5s); owner_C never runs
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

if __name__ == "__main__":
    unittest.main()
