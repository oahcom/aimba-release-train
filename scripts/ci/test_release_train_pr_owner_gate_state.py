#!/usr/bin/env python3
"""Unit tests for PR owner-gate budget, prioritization, and transient rollback state."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import _release_train_owner_gate_state as state_mod
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci.test_release_train_pr_owner_gate import (
    BASE_SHA,
    MAIN_SHA,
    SHA_A,
    SHA_B,
    SHA_C,
    SHA_D,
    _comment,
    _make_pr,
)


class TestOwnerGateBudgetAndRollbackState(unittest.TestCase):
    def test_scan_per_cycle_cap_stops_after_dispatched_limit_and_logs(self) -> None:
        prs = [_make_pr(n, head_sha=SHA_A) for n in (501, 502, 503, 504)]
        dispatched_prs: list[int] = []
        comment_fetches: list[int] = []
        stderr_buf = io.StringIO()
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(gate.MAX_PRS_PER_CYCLE_ENV, None)
            with mock.patch("sys.stderr", stderr_buf):
                actions = gate.scan_release_prs_for_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    active_release_branch="release/2026-12-13",
                    trusted_logins=["oahcom"],
                    attempt_state_path=Path(td) / "attempts.json",
                    list_prs_fn=lambda _r, _b: prs,
                    get_comments_fn=lambda _r, n: (comment_fetches.append(n), [])[1],
                    run_owner_review_fn=lambda _r, pr, **_k: (dispatched_prs.append(int(pr["number"])), gate.OwnerReviewOutcome("passed", "ok"))[1],
                    post_comment_fn=lambda *_a: None,
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                )
        self.assertEqual(dispatched_prs, [501, 502])
        self.assertEqual(comment_fetches, [501, 502])
        self.assertEqual([a.pr_number for a in actions], [501, 502])
        self.assertIn("cap_reached=True", stderr_buf.getvalue())
        self.assertIn("dispatched=2", stderr_buf.getvalue())
        self.assertIn("remaining_unchecked=2", stderr_buf.getvalue())

    def test_scan_skipped_and_already_receipted_prs_do_not_consume_cap(self) -> None:
        prs = [
            _make_pr(601, is_draft=True),
            _make_pr(602, head="sync/main-to-release-2026-12-13", author="oahcom"),
            _make_pr(603, head_sha=SHA_A),  # already passed
            _make_pr(604, head_sha=SHA_B),  # cap 2/2 already reached, waiting_for_new_commit
            _make_pr(605, head_sha=SHA_A),  # dispatched #1
            _make_pr(606, head_sha=SHA_A),  # dispatched #2
            _make_pr(607, head_sha=SHA_A),  # should NOT be dispatched
        ]
        comments_map = {
            603: [_comment(gate.format_owner_gate_receipt(1, SHA_A, "passed"))],
            604: [
                _comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested")),
                _comment(gate.format_owner_gate_receipt(2, SHA_B, "changes_requested")),
            ],
        }
        dispatched_prs: list[int] = []
        with tempfile.TemporaryDirectory() as td:
            actions = gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-13",
                trusted_logins=["oahcom"],
                attempt_state_path=Path(td) / "attempts.json",
                max_prs_per_cycle=2,
                list_prs_fn=lambda _r, _b: prs,
                get_comments_fn=lambda _r, n: comments_map.get(n, []),
                run_owner_review_fn=lambda _r, pr, **_k: (dispatched_prs.append(int(pr["number"])), gate.OwnerReviewOutcome("passed", "ok"))[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
        self.assertEqual(dispatched_prs, [605, 606])
        self.assertEqual([(a.pr_number, a.action) for a in actions], [
            (603, "already_passed"),
            (604, "waiting_for_new_commit"),
            (605, "reviewed_run1"),
            (606, "reviewed_run1"),
        ])

    def test_resolve_max_prs_per_cycle_env_fallback_and_hook_passthrough(self) -> None:
        for bad_val in ("0", "-3", "abc", "1.5", str(gate.MAX_ALLOWED_PRS_PER_CYCLE + 1)):
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, {gate.MAX_PRS_PER_CYCLE_ENV: bad_val}, clear=False), \
                 mock.patch("sys.stderr", stderr_buf):
                self.assertEqual(gate.resolve_max_prs_per_cycle(), 2)
            self.assertIn("WARNING", stderr_buf.getvalue())

        self.assertEqual(gate.resolve_max_prs_per_cycle(True), 2)  # type: ignore[arg-type]
        self.assertEqual(gate.resolve_max_prs_per_cycle(gate.MAX_ALLOWED_PRS_PER_CYCLE + 1), 2)

        with mock.patch.dict(os.environ, {gate.MAX_PRS_PER_CYCLE_ENV: "4"}, clear=False):
            self.assertEqual(gate.resolve_max_prs_per_cycle(), 4)

        for bad_budget in ("0", "-10", "abc", "nan", "inf", str(gate.MAX_ALLOWED_TIME_BUDGET_SECONDS + 1)):
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, {gate.TIME_BUDGET_SECONDS_ENV: bad_budget}, clear=False), \
                 mock.patch("sys.stderr", stderr_buf):
                self.assertEqual(gate.resolve_time_budget_seconds(), float(gate.DEFAULT_TIME_BUDGET_SECONDS))
            self.assertIn("WARNING", stderr_buf.getvalue())

        self.assertEqual(gate.resolve_time_budget_seconds(True), float(gate.DEFAULT_TIME_BUDGET_SECONDS))  # type: ignore[arg-type]
        self.assertEqual(gate.resolve_time_budget_seconds(float("inf")), float(gate.DEFAULT_TIME_BUDGET_SECONDS))
        self.assertEqual(gate.resolve_time_budget_seconds(10**400), 180.0)

        with mock.patch.dict(os.environ, {gate.TIME_BUDGET_SECONDS_ENV: "90.5"}, clear=False):
            self.assertEqual(gate.resolve_time_budget_seconds(), 90.5)

        captured: dict[str, Any] = {}
        turbo_helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture",
            cst_date="2026-12-13",
            repo_dir="/tmp",
            max_prs_per_cycle=3,
            time_budget_seconds=120,
            main_sync_fn=lambda **_k: type("R", (), {"action": "in_sync", "pr_number": None})(),
            owner_gate_fn=lambda **kw: (captured.update(kw), [])[1],
            reconcile_protection_fn=lambda *_a, **_k: {"status": "skipped"},
        )
        self.assertEqual(captured.get("max_prs_per_cycle"), 3)
        self.assertEqual(captured.get("time_budget_seconds"), 120)

    def test_non_transient_error_does_not_rollback_run1_or_run2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Run 1: deterministic ValueError (e.g. invalid outcome status) keeps reservation fail-closed.
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            ai_calls: list[int] = []
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(700, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("invalid_status", "bad"))[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act1.action, "error")
            act1_next = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(700, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(2), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act1_next.action, "attempt_already_recorded")
            self.assertEqual(ai_calls, [1])

            # Run 2: deterministic ValueError keeps Run 2 reservation fail-closed and removes retry label.
            state_path2 = Path(td) / "pr_owner_gate_attempts_run2.json"
            state_path2.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#701": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            pr = _make_pr(701, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []
            act_bad = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path2,
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("timeout", "bad status"),
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act_bad.action, "error")
            self.assertEqual(removed_labels, [701])
            saved = json.loads(state_path2.read_text(encoding="utf-8"))
            self.assertEqual(
                saved["oahcom/aimemorybrainarchitecture#701"],
                [{"run": 1, "head": SHA_A}, {"run": 2, "head": SHA_B}],
            )

    def test_transient_rollback_enforces_bounded_cap_and_fail_closes(self) -> None:
        self.assertEqual(gate.MAX_TRANSIENT_RETRIES, 1)
        self.assertEqual(gate.MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT, 1)
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            pr = _make_pr(702, head_sha=SHA_A)
            ai_calls: list[int] = []
            # First transient failure rolls back once (cap = MAX_TRANSIENT_RETRIES = 1).
            for idx in range(gate.MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT):
                act = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr,
                    comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, _i=idx, **_k: (
                        ai_calls.append(_i),
                        (_ for _ in ()).throw(TimeoutError("bridge timeout")),
                    )[1],
                    post_comment_fn=lambda *_a: None,
                )
                self.assertEqual(act.action, "error")
                saved = json.loads(state_path.read_text(encoding="utf-8"))
                self.assertNotIn("oahcom/aimemorybrainarchitecture#702", saved)

            # 2nd transient failure hits cap -> fail-closed (keeps reservation).
            act_cap = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls.append(99),
                    (_ for _ in ()).throw(gate.TransientOwnerReviewError("dispatch failed: OUTCOME_UNKNOWN")),
                )[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act_cap.action, "error")
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["oahcom/aimemorybrainarchitecture#702"], [{"run": 1, "head": SHA_A}])

            # 3rd cycle -> blocked immediately with 0 AI calls.
            act_blocked = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(100), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act_blocked.action, "attempt_already_recorded")
            self.assertEqual(len(ai_calls), gate.MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT + 1)

    def test_run2_second_transient_failure_locks_fail_closed_and_removes_retry_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            state_path.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#704": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            pr = _make_pr(704, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []
            ai_calls: list[int] = []

            # 1st transient failure on Run 2 -> rolled back once, retry label preserved.
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls.append(1),
                    (_ for _ in ()).throw(subprocess.TimeoutExpired(["chatgpt_eval_dispatch.py"], 900)),
                )[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act1.action, "error")
            self.assertEqual(removed_labels, [])
            saved1 = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved1["oahcom/aimemorybrainarchitecture#704"], [{"run": 1, "head": SHA_A}])

            # 2nd transient failure on Run 2 -> cap exhausted, locked fail-closed, retry label removed.
            act2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls.append(2),
                    (_ for _ in ()).throw(gate.TransientOwnerReviewError("dispatch failed: timeout")),
                )[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act2.action, "error")
            self.assertEqual(removed_labels, [704])
            saved2 = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(
                saved2["oahcom/aimemorybrainarchitecture#704"],
                [{"run": 1, "head": SHA_A}, {"run": 2, "head": SHA_B}],
            )

            # 3rd cycle -> blocked immediately with 0 AI calls.
            act3 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(3), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act3.action, "attempt_already_recorded")
            self.assertEqual(ai_calls, [1, 2])

    def test_rollback_failure_returns_false_does_not_preserve_retry_label_or_claim_rolled_back(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            state_path.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#705": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            pr = _make_pr(705, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []
            stderr_buf = io.StringIO()

            with mock.patch.object(gate, "_release_reserved_attempt_on_transient_error", return_value=False), \
                 mock.patch("sys.stderr", stderr_buf):
                act = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr,
                    comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(TimeoutError("bridge timeout")),
                    post_comment_fn=lambda *_a: None,
                    remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                )
            self.assertEqual(act.action, "error")
            self.assertEqual(removed_labels, [705])
            self.assertNotIn("attempt rolled back", stderr_buf.getvalue())

            # Also verify InterruptedError rollback failure returns False and removes Run 2 retry label.
            state_path2 = Path(td) / "pr_owner_gate_attempts_int.json"
            state_path2.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#706": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            pr2 = _make_pr(706, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            removed_labels2: list[int] = []
            stderr_buf2 = io.StringIO()
            with mock.patch.object(gate, "_release_reserved_attempt", return_value=False), \
                 mock.patch("sys.stderr", stderr_buf2):
                act_int = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr2,
                    comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path2,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(InterruptedError("sigterm")),
                    post_comment_fn=lambda *_a: None,
                    remove_retry_label_fn=lambda _r, n: removed_labels2.append(n),
                )
            self.assertEqual(act_int.action, "stopped")
            self.assertEqual(removed_labels2, [706])
            self.assertIn("interrupt rollback failed", stderr_buf2.getvalue())

    def test_scan_admission_budget_recheck_after_comment_fetch_skips_review(self) -> None:
        prs = [_make_pr(n, head_sha=SHA_A) for n in (811, 812)]
        now = [2000.0]
        comment_fetches: list[int] = []
        dispatched_prs: list[int] = []
        stderr_buf = io.StringIO()

        def _slow_comments(_r: str, pr_number: int) -> list[dict[str, Any]]:
            comment_fetches.append(pr_number)
            now[0] += 181.0
            return []

        with mock.patch("sys.stderr", stderr_buf):
            actions = gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-13",
                trusted_logins=["oahcom"],
                max_prs_per_cycle=5,
                time_budget_seconds=180,
                clock_fn=lambda: now[0],
                list_prs_fn=lambda _r, _b: prs,
                get_comments_fn=_slow_comments,
                run_owner_review_fn=lambda _r, pr, **_k: (
                    dispatched_prs.append(int(pr["number"])),
                    gate.OwnerReviewOutcome("passed", "ok"),
                )[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
        self.assertEqual(comment_fetches, [811])
        self.assertEqual(dispatched_prs, [])
        self.assertEqual(actions, [])
        err = stderr_buf.getvalue()
        self.assertIn("admission time budget reached", err)
        self.assertIn("time_budget_reached=True", err)
        self.assertIn("dispatched=0", err)
        self.assertIn("remaining_unchecked=2", err)

    def test_run2_transient_timeout_rollback_preserves_run1_and_retry_label_until_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            state_path.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#703": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            pr = _make_pr(703, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []

            act_timeout = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(TimeoutError("bridge timeout")),
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act_timeout.action, "error")
            self.assertEqual(removed_labels, [])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["oahcom/aimemorybrainarchitecture#703"], [{"run": 1, "head": SHA_A}])

            posted: list[str] = []
            act_ok = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "all good"),
                post_comment_fn=lambda _r, _n, b: posted.append(b),
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act_ok.action, "reviewed_run2")
            self.assertEqual(len(posted), 1)
            self.assertEqual(removed_labels, [703])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(
                saved["oahcom/aimemorybrainarchitecture#703"],
                [{"run": 1, "head": SHA_A}, {"run": 2, "head": SHA_B}],
            )

    def test_default_list_open_prs_graphql_populates_conflict_and_deprioritizes(self) -> None:
        graphql_pages = [
            {
                "data": {
                    "repository": {
                        "pullRequests": {
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                            "nodes": [
                                {
                                    "number": 951, "title": "conflicted rfr",
                                    "baseRefName": "release/2026-12-14", "baseRefOid": BASE_SHA,
                                    "headRefName": "fix/a", "headRefOid": SHA_A,
                                    "isDraft": False, "isCrossRepository": False,
                                    "mergeable": "CONFLICTING", "mergeStateStatus": "DIRTY",
                                    "author": {"login": "oahcom"},
                                    "labels": {"nodes": [{"name": "ready-for-release"}]},
                                },
                                {
                                    "number": 952, "title": "clean regular",
                                    "baseRefName": "release/2026-12-14", "baseRefOid": BASE_SHA,
                                    "headRefName": "fix/b", "headRefOid": SHA_B,
                                    "isDraft": False, "isCrossRepository": False,
                                    "mergeable": "MERGEABLE", "mergeStateStatus": "BEHIND",
                                    "author": {"login": "oahcom"},
                                    "labels": {"nodes": []},
                                },
                                {
                                    "number": 953, "title": "clean rfr",
                                    "baseRefName": "release/2026-12-14", "baseRefOid": BASE_SHA,
                                    "headRefName": "fix/c", "headRefOid": SHA_C,
                                    "isDraft": False, "isCrossRepository": False,
                                    "mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN",
                                    "author": {"login": "oahcom"},
                                    "labels": {"nodes": [{"name": "ready-for-release"}]},
                                },
                            ],
                        }
                    }
                }
            }
        ]
        with mock.patch.object(gate, "_gh_json", return_value=graphql_pages) as mocked_gh:
            prs = gate._default_list_open_prs("oahcom/AiMemoryBrainArchitecture", "release/2026-12-14")
        self.assertIn("graphql", mocked_gh.call_args[0][0])
        self.assertTrue(gate._pr_has_conflict(prs[0]))
        self.assertFalse(gate._pr_has_conflict(prs[1]))
        self.assertFalse(gate._pr_has_conflict(prs[2]))
        dispatched: list[int] = []
        with tempfile.TemporaryDirectory() as td:
            gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-14",
                trusted_logins=["oahcom"],
                attempt_state_path=Path(td) / "attempts.json",
                max_prs_per_cycle=2,
                list_prs_fn=lambda _r, _b: prs,
                get_comments_fn=lambda _r, _n: [],
                run_owner_review_fn=lambda _r, pr, **_k: (
                    dispatched.append(int(pr["number"])),
                    gate.OwnerReviewOutcome("passed", "ok"),
                )[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
        self.assertEqual(dispatched, [953, 952])

    def test_scan_time_budget_truncates_and_logs_summary(self) -> None:
        prs = [_make_pr(n, head_sha=SHA_A) for n in (801, 802, 803)]
        now = [1000.0]
        dispatched_prs: list[int] = []
        stderr_buf = io.StringIO()

        def _slow_review(_r: str, pr: dict[str, Any], **_k: Any) -> gate.OwnerReviewOutcome:
            dispatched_prs.append(int(pr["number"]))
            now[0] += 185.0
            return gate.OwnerReviewOutcome("passed", "ok")

        with tempfile.TemporaryDirectory() as td, mock.patch("sys.stderr", stderr_buf):
            actions = gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-13",
                trusted_logins=["oahcom"],
                attempt_state_path=Path(td) / "attempts.json",
                max_prs_per_cycle=5,
                time_budget_seconds=180,
                clock_fn=lambda: now[0],
                list_prs_fn=lambda _r, _b: prs,
                get_comments_fn=lambda _r, _n: [],
                run_owner_review_fn=_slow_review,
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
        self.assertEqual(dispatched_prs, [801])
        self.assertEqual([a.pr_number for a in actions], [801])
        err = stderr_buf.getvalue()
        self.assertIn("time_budget_reached=True", err)
        self.assertIn("budget_seconds=180.0", err)
        self.assertIn("dispatched=1", err)
        self.assertIn("remaining_unchecked=2", err)

    def test_scan_prioritizes_ready_for_release_and_deprioritizes_conflicted_prs(self) -> None:
        pr_regular = _make_pr(901, head_sha=SHA_A)
        pr_conflicted = _make_pr(902, head_sha=SHA_A)
        pr_conflicted["mergeable_state"] = "dirty"
        pr_ready = _make_pr(903, head_sha=SHA_A, labels=["ready-for-release"])
        pr_conflicted_ready = _make_pr(904, head_sha=SHA_A, labels=["ready-for-release"])
        pr_conflicted_ready["mergeable"] = False
        dispatched_prs: list[int] = []
        with tempfile.TemporaryDirectory() as td:
            actions = gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-13",
                trusted_logins=["oahcom"],
                attempt_state_path=Path(td) / "attempts.json",
                max_prs_per_cycle=2,
                list_prs_fn=lambda _r, _b: [pr_regular, pr_conflicted, pr_ready, pr_conflicted_ready],
                get_comments_fn=lambda _r, _n: [],
                run_owner_review_fn=lambda _r, pr, **_k: (
                    dispatched_prs.append(int(pr["number"])),
                    gate.OwnerReviewOutcome("passed", "ok"),
                )[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
        self.assertEqual(dispatched_prs, [903, 901])
        self.assertEqual([a.pr_number for a in actions], [903, 901])

    def test_plain_runtime_error_does_not_rollback_run1_or_run2_and_cleans_retry_label(self) -> None:
        self.assertFalse(gate._is_transient_owner_review_error(RuntimeError("missing authoritative AIMBA_RELEASE_APPROVAL block")))
        self.assertFalse(gate._is_transient_owner_review_error(RuntimeError("eval_cmd is not configured for owner gate dispatch")))
        self.assertTrue(gate._is_transient_owner_review_error(gate.TransientOwnerReviewError("dispatch failed: timeout")))
        self.assertTrue(gate._is_transient_owner_review_error(TimeoutError("bridge timeout")))

        with tempfile.TemporaryDirectory() as td:
            # Run 1: plain RuntimeError (e.g. missing approval block) keeps reservation fail-closed.
            state_path1 = Path(td) / "attempts_run1.json"
            ai_calls_r1: list[int] = []
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(710, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path1,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls_r1.append(1),
                    (_ for _ in ()).throw(RuntimeError("PR #710 owner_A dispatch failed: missing authoritative AIMBA_RELEASE_APPROVAL block")),
                )[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act1.action, "error")
            act1_next = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(710, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path1,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls_r1.append(2), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act1_next.action, "attempt_already_recorded")
            self.assertEqual(ai_calls_r1, [1])

            # Run 2: plain RuntimeError (e.g. eval_cmd not configured) keeps reservation fail-closed and cleans retry label.
            state_path2 = Path(td) / "attempts_run2.json"
            state_path2.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#711": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            pr2 = _make_pr(711, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments2 = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []
            ai_calls_r2: list[int] = []
            act2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr2,
                comments=comments2, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path2,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls_r2.append(1),
                    (_ for _ in ()).throw(RuntimeError("eval_cmd is not configured for owner gate dispatch")),
                )[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act2.action, "error")
            self.assertEqual(removed_labels, [711])
            act2_next = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr2,
                comments=comments2, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path2,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls_r2.append(2), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act2_next.action, "attempt_already_recorded")
            self.assertEqual(ai_calls_r2, [1])
            saved2 = json.loads(state_path2.read_text(encoding="utf-8"))
            self.assertEqual(
                saved2["oahcom/aimemorybrainarchitecture#711"],
                [{"run": 1, "head": SHA_A}, {"run": 2, "head": SHA_B}],
            )

    def test_transient_owner_review_error_rolls_back_once_then_locks_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts_transient.json"
            state_path.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#712": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            pr = _make_pr(712, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []
            ai_calls: list[int] = []

            # 1st TransientOwnerReviewError rolls back once and preserves retry label.
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls.append(1),
                    (_ for _ in ()).throw(gate.TransientOwnerReviewError("dispatch failed: 429 rate_limit")),
                )[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act1.action, "error")
            self.assertEqual(removed_labels, [])
            saved1 = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved1["oahcom/aimemorybrainarchitecture#712"], [{"run": 1, "head": SHA_A}])

            # 2nd TransientOwnerReviewError hits cap -> locks fail-closed and cleans retry label.
            act2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls.append(2),
                    (_ for _ in ()).throw(gate.TransientOwnerReviewError("dispatch failed: OUTCOME_UNKNOWN")),
                )[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act2.action, "error")
            self.assertEqual(removed_labels, [712])
            act3 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr,
                comments=comments, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(3), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act3.action, "attempt_already_recorded")
            self.assertEqual(ai_calls, [1, 2])

    def test_default_run_owner_review_error_classification(self) -> None:
        pr = _make_pr(713, head_sha=SHA_A)
        with self.assertRaises(RuntimeError) as ctx_cfg:
            gate._default_run_owner_review("oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="", repo_root=Path("/tmp"))
        self.assertFalse(gate._is_transient_owner_review_error(ctx_cfg.exception))

        bad_pr = dict(pr, headRefOid="not-a-sha")
        with self.assertRaises(RuntimeError) as ctx_sha:
            gate._default_run_owner_review("oahcom/AiMemoryBrainArchitecture", bad_pr, eval_cmd="echo ok", repo_root=Path("/tmp"))
        self.assertFalse(gate._is_transient_owner_review_error(ctx_sha.exception))

        ok_proc = subprocess.CompletedProcess(["git"], 0, stdout=f"{BASE_SHA}\n", stderr="")
        fake_plan = {"prompts": {"owner_A": {"owner": "A", "prompt": "review"}}}
        with mock.patch.object(gate, "managed_repo_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(gate, "build_github_git_env", return_value={}), \
             mock.patch.object(gate.subprocess, "run", return_value=ok_proc), \
             mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "src/a.py"}]), \
             mock.patch.object(gate.pr_preflight_cli, "build_preflight_plan", return_value=fake_plan):
            # Deterministic missing approval block -> plain RuntimeError (not transient).
            with mock.patch.object(
                gate.pr_preflight_cli,
                "dispatch_preflight_prompts",
                return_value={"owner_A": {"returncode": 0, "validation_ok": False, "validation_reason": "missing authoritative AIMBA_RELEASE_APPROVAL block", "stderr": "connection established"}},
            ):
                with self.assertRaises(RuntimeError) as ctx_perm:
                    gate._default_run_owner_review("oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=Path("/tmp"))
                self.assertNotIsInstance(ctx_perm.exception, gate.TransientOwnerReviewError)
                self.assertFalse(gate._is_transient_owner_review_error(ctx_perm.exception))

            # Transient dispatch outcomes -> TransientOwnerReviewError.
            for res in (
                {"returncode": 0, "validation_ok": False, "validation_reason": "OUTCOME_UNKNOWN"},
                {"returncode": 1, "validation_ok": False, "validation_reason": "nonzero_exit", "stderr": "HTTP 429 rate_limit cooldown"},
                {"returncode": 1, "validation_ok": False, "validation_reason": "nonzero_exit", "stderr": "503 Service Unavailable"},
            ):
                with mock.patch.object(gate.pr_preflight_cli, "dispatch_preflight_prompts", return_value={"owner_A": res}):
                    with self.assertRaises(gate.TransientOwnerReviewError) as ctx_tr:
                        gate._default_run_owner_review("oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=Path("/tmp"))
                    self.assertTrue(gate._is_transient_owner_review_error(ctx_tr.exception))

    def test_transient_rollback_rejects_float_prior_count_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            rb_key = f"oahcom/aimemorybrainarchitecture#714:1:{SHA_A}"
            state_path.write_text(
                json.dumps({
                    "oahcom/aimemorybrainarchitecture#714": [{"run": 1, "head": SHA_A}],
                    "_transient_rollbacks": {rb_key: 0.9},
                }),
                encoding="utf-8",
            )
            rolled_back = gate._release_reserved_attempt_on_transient_error(
                state_path, "oahcom/AiMemoryBrainArchitecture", 714, 1, SHA_A,
            )
            self.assertFalse(rolled_back)
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["oahcom/aimemorybrainarchitecture#714"], [{"run": 1, "head": SHA_A}])
            self.assertEqual(saved["_transient_rollbacks"][rb_key], 0.9)

    def test_default_run_owner_review_gh_api_transient_vs_fail_closed(self) -> None:
        pr = _make_pr(715, head_sha=SHA_A)
        git_ok = subprocess.CompletedProcess(["git"], 0, stdout=f"{BASE_SHA}\n", stderr="")

        def _make_subprocess_side_effect(gh_proc: subprocess.CompletedProcess[str]):
            def _run(cmd, **_kwargs):
                if cmd and cmd[0] == "gh":
                    return gh_proc
                return git_ok
            return _run

        transient_stderrs = (
            "gh: Service Unavailable (HTTP 503)",
            "gh: API rate limit exceeded (HTTP 429)",
            "read tcp 10.0.0.1:443: ECONNRESET",
            "gh: Request Timeout (HTTP 408)",
            "dial tcp 140.82.114.6:443: connect: ECONNREFUSED",
            "Post https://api.github.com: socket hang up",
            "Could not resolve host: api.github.com",
        )
        with mock.patch.object(gate, "managed_repo_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(gate, "build_github_git_env", return_value={}):
            for stderr in transient_stderrs:
                with self.subTest(transient_stderr=stderr):
                    gh_fail = subprocess.CompletedProcess(["gh"], 1, stdout="", stderr=stderr)
                    with mock.patch.object(gate.subprocess, "run", side_effect=_make_subprocess_side_effect(gh_fail)):
                        with self.assertRaises(gate.TransientOwnerReviewError) as ctx_tr:
                            gate._default_run_owner_review(
                                "oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=Path("/tmp"),
                            )
                        self.assertTrue(gate._is_transient_owner_review_error(ctx_tr.exception))

            non_transient_procs = (
                ("http_404", subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="gh: Not Found (HTTP 404)")),
                ("http_403_non_rate_limit", subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="gh: Resource not accessible by integration (HTTP 403)")),
                ("invalid_json", subprocess.CompletedProcess(["gh"], 0, stdout="{invalid-json", stderr="")),
            )
            for label, gh_proc in non_transient_procs:
                with self.subTest(non_transient=label):
                    with mock.patch.object(gate.subprocess, "run", side_effect=_make_subprocess_side_effect(gh_proc)):
                        with self.assertRaises(RuntimeError) as ctx_perm:
                            gate._default_run_owner_review(
                                "oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=Path("/tmp"),
                            )
                        self.assertNotIsInstance(ctx_perm.exception, gate.TransientOwnerReviewError)
                        self.assertFalse(gate._is_transient_owner_review_error(ctx_perm.exception))

    def test_evaluate_pr_owner_gate_gh_api_transient_rollback_once_and_non_transient_locks(self) -> None:
        git_ok = subprocess.CompletedProcess(["git"], 0, stdout=f"{BASE_SHA}\n", stderr="")

        with tempfile.TemporaryDirectory() as td:
            # Transient gh api errors: 1st rolls back, 2nd locks fail-closed.
            state_tr = Path(td) / "attempts_gh_transient.json"
            pr_tr = _make_pr(716, head_sha=SHA_A)
            gh_calls = [0]
            gh_responses = [
                subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="gh: Service Unavailable (HTTP 503)"),
                subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="read tcp 10.0.0.1:443: ECONNRESET"),
            ]

            def _run_tr(cmd, **_kwargs):
                if cmd and cmd[0] == "gh":
                    idx = gh_calls[0]
                    gh_calls[0] += 1
                    return gh_responses[idx]
                return git_ok

            with mock.patch.object(gate, "managed_repo_lock", return_value=contextlib.nullcontext()), \
                 mock.patch.object(gate, "build_github_git_env", return_value={}), \
                 mock.patch.object(gate.subprocess, "run", side_effect=_run_tr):
                act1 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr_tr, comments=[],
                    trusted_logins=frozenset({"oahcom"}), eval_cmd="echo ok",
                    repo_root=Path("/tmp"), attempt_state_path=state_tr,
                    post_comment_fn=lambda *_a: None,
                )
                self.assertEqual(act1.action, "error")
                saved1 = json.loads(state_tr.read_text(encoding="utf-8"))
                self.assertNotIn("oahcom/aimemorybrainarchitecture#716", saved1)
                self.assertEqual(saved1["_transient_rollbacks"][f"oahcom/aimemorybrainarchitecture#716:1:{SHA_A}"], 1)

                act2 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr_tr, comments=[],
                    trusted_logins=frozenset({"oahcom"}), eval_cmd="echo ok",
                    repo_root=Path("/tmp"), attempt_state_path=state_tr,
                    post_comment_fn=lambda *_a: None,
                )
                self.assertEqual(act2.action, "error")
                saved2 = json.loads(state_tr.read_text(encoding="utf-8"))
                self.assertEqual(saved2["oahcom/aimemorybrainarchitecture#716"], [{"run": 1, "head": SHA_A}])

                act3 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr_tr, comments=[],
                    trusted_logins=frozenset({"oahcom"}), eval_cmd="echo ok",
                    repo_root=Path("/tmp"), attempt_state_path=state_tr,
                    post_comment_fn=lambda *_a: None,
                )
                self.assertEqual(act3.action, "attempt_already_recorded")
                self.assertEqual(gh_calls[0], 2)

            # Non-transient gh api errors (404 / 403 non-rate-limit / invalid JSON): lock immediately without rollback.
            for offset, gh_proc in enumerate((
                subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="gh: Not Found (HTTP 404)"),
                subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="gh: Forbidden (HTTP 403)"),
                subprocess.CompletedProcess(["gh"], 0, stdout="not-json", stderr=""),
            )):
                pr_num = 717 + offset
                state_perm = Path(td) / f"attempts_gh_perm_{pr_num}.json"
                pr_perm = _make_pr(pr_num, head_sha=SHA_A)
                perm_calls = [0]

                def _run_perm(cmd, _proc=gh_proc, _calls=perm_calls, **_kwargs):
                    if cmd and cmd[0] == "gh":
                        _calls[0] += 1
                        return _proc
                    return git_ok

                with mock.patch.object(gate, "managed_repo_lock", return_value=contextlib.nullcontext()), \
                     mock.patch.object(gate, "build_github_git_env", return_value={}), \
                     mock.patch.object(gate.subprocess, "run", side_effect=_run_perm):
                    a1 = gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture", pr_perm, comments=[],
                        trusted_logins=frozenset({"oahcom"}), eval_cmd="echo ok",
                        repo_root=Path("/tmp"), attempt_state_path=state_perm,
                        post_comment_fn=lambda *_a: None,
                    )
                    self.assertEqual(a1.action, "error")
                    a2 = gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture", pr_perm, comments=[],
                        trusted_logins=frozenset({"oahcom"}), eval_cmd="echo ok",
                        repo_root=Path("/tmp"), attempt_state_path=state_perm,
                        post_comment_fn=lambda *_a: None,
                    )
                    self.assertEqual(a2.action, "attempt_already_recorded")
                    self.assertEqual(perm_calls[0], 1)

    def test_default_run_owner_review_mixed_protocol_bug_and_transient_stays_fail_closed(self) -> None:
        pr = _make_pr(720, head_sha=SHA_A)
        ok_proc = subprocess.CompletedProcess(["git"], 0, stdout=f"{BASE_SHA}\n", stderr="")
        fake_plan = {"prompts": {"owner_A": {"owner": "A"}, "owner_B": {"owner": "B"}}}
        mixed_results = {
            "owner_A": {
                "returncode": 0, "validation_ok": False,
                "validation_reason": "missing authoritative AIMBA_RELEASE_APPROVAL block",
                "verdict": "UNKNOWN", "is_bug": True, "bug_code": "missing_approval_block",
            },
            "owner_B": {
                "returncode": 1, "validation_ok": False,
                "validation_reason": "nonzero_exit", "stderr": "HTTP 503 Service Unavailable",
            },
        }
        with mock.patch.object(gate, "managed_repo_lock", return_value=contextlib.nullcontext()), \
             mock.patch.object(gate, "build_github_git_env", return_value={}), \
             mock.patch.object(gate.subprocess, "run", return_value=ok_proc), \
             mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "src/a.py"}]), \
             mock.patch.object(gate.pr_preflight_cli, "build_preflight_plan", return_value=fake_plan), \
             mock.patch.object(gate.pr_preflight_cli, "dispatch_preflight_prompts", return_value=mixed_results):
            with self.assertRaises(gate.OwnerReviewProtocolBugError) as ctx:
                gate._default_run_owner_review(
                    "oahcom/AiMemoryBrainArchitecture", pr, eval_cmd="echo ok", repo_root=Path("/tmp"),
                )
            self.assertEqual(ctx.exception.bug_code, "missing_approval_block")
            self.assertFalse(gate._is_transient_owner_review_error(ctx.exception))

    def test_stale_and_legacy_attempt_recovery_is_bounded_and_logs_explicitly(self) -> None:
        from scripts.ci import _release_train_owner_gate_state as state_mod

        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(state_mod.resolve_stale_attempt_ttl_seconds(env={}), state_mod.DEFAULT_STALE_ATTEMPT_TTL_SECONDS)
            self.assertEqual(state_mod.resolve_stale_attempt_ttl_seconds(env={state_mod.STALE_ATTEMPT_TTL_SECONDS_ENV: "999999"}), state_mod.MAX_STALE_ATTEMPT_TTL_SECONDS)
            self.assertEqual(state_mod.resolve_stale_attempt_ttl_seconds(env={state_mod.STALE_ATTEMPT_TTL_SECONDS_ENV: "5"}), state_mod.DEFAULT_STALE_ATTEMPT_TTL_SECONDS)
            self.assertEqual(state_mod.resolve_max_stale_recoveries(env={}), state_mod.DEFAULT_STALE_RECOVERIES)
            self.assertEqual(state_mod.resolve_max_stale_recoveries(env={state_mod.MAX_STALE_RECOVERIES_ENV: "99"}), state_mod.MAX_ALLOWED_STALE_RECOVERIES)

        with tempfile.TemporaryDirectory() as td:
            # 1) Legacy un-metadated entry (e.g. #4187 with untrusted comment & no trusted receipt) recovers once and completes.
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            state_path.write_text(
                json.dumps({"oahcom/aimemorybrainarchitecture#4187": [{"run": 1, "head": SHA_A}]}),
                encoding="utf-8",
            )
            untrusted_comments = [{"author": {"login": "oahcom0831-design"}, "body": gate.format_owner_gate_receipt(1, SHA_A, "passed")}]
            ai_calls: list[int] = []
            posted: list[str] = []
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                act = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    _make_pr(4187, head_sha=SHA_A),
                    comments=untrusted_comments,
                    trusted_logins=gate.DEFAULT_TRUSTED_LOGINS,
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed", "ok"))[1],
                    post_comment_fn=lambda _r, _n, body: posted.append(body),
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                )
            self.assertEqual(act.action, "reviewed_run1")
            self.assertEqual(ai_calls, [1])
            self.assertEqual(len(posted), 1)
            self.assertIn("legacy_missing_metadata", err_buf.getvalue())

            # Completed attempt without trusted receipt in comments stays fail-closed and logs explicitly.
            err_buf2 = io.StringIO()
            with contextlib.redirect_stderr(err_buf2):
                act_dup = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    _make_pr(4187, head_sha=SHA_A),
                    comments=untrusted_comments,
                    trusted_logins=gate.DEFAULT_TRUSTED_LOGINS,
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(2), gate.OwnerReviewOutcome("passed", "ok"))[1],
                )
            self.assertEqual(act_dup.action, "attempt_already_recorded")
            self.assertEqual(ai_calls, [1])
            self.assertIn("ATTEMPT_ALREADY_RECORDED", err_buf2.getvalue())

            # 2) Dead-PID in-flight attempt recovers up to MAX_STALE_RECOVERIES (2) then fails closed; active in-flight never stolen.
            state_dead = Path(td) / "dead_pid.json"
            now = [1000.0]
            ok_first = state_mod.try_reserve_attempt_with_lock(
                state_dead, "oahcom/AiMemoryBrainArchitecture", 4188, 1, SHA_B,
                lock_fn=gate.managed_repo_lock, max_runs=2,
                now_fn=lambda: now[0], pid_fn=lambda: 11111, is_pid_alive_fn=lambda p: p == 11111,
            )
            self.assertTrue(ok_first)
            # Active in-flight (same pid/alive pid within TTL) -> fail-closed
            err_active = io.StringIO()
            with contextlib.redirect_stderr(err_active):
                ok_active = state_mod.try_reserve_attempt_with_lock(
                    state_dead, "oahcom/AiMemoryBrainArchitecture", 4188, 1, SHA_B,
                    lock_fn=gate.managed_repo_lock, max_runs=2,
                    now_fn=lambda: now[0] + 10.0, pid_fn=lambda: 22222, is_pid_alive_fn=lambda p: p == 11111,
                )
            self.assertFalse(ok_active)
            self.assertIn("active_in_flight", err_active.getvalue())
            # Dead pid -> recovers twice (cap=2), 3rd attempt fails closed
            for idx in range(state_mod.DEFAULT_STALE_RECOVERIES):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertTrue(
                        state_mod.try_reserve_attempt_with_lock(
                            state_dead, "oahcom/AiMemoryBrainArchitecture", 4188, 1, SHA_B,
                            lock_fn=gate.managed_repo_lock, max_runs=2,
                            now_fn=lambda: now[0] + 20.0, pid_fn=lambda i=idx: 33333 + i, is_pid_alive_fn=lambda _p: False,
                        )
                    )
            err_cap = io.StringIO()
            with contextlib.redirect_stderr(err_cap):
                ok_cap = state_mod.try_reserve_attempt_with_lock(
                    state_dead, "oahcom/AiMemoryBrainArchitecture", 4188, 1, SHA_B,
                    lock_fn=gate.managed_repo_lock, max_runs=2,
                    now_fn=lambda: now[0] + 30.0, pid_fn=lambda: 44444, is_pid_alive_fn=lambda _p: False,
                )
            self.assertFalse(ok_cap)
            self.assertIn("stale recovery cap reached", err_cap.getvalue())

    def test_transient_rollback_is_not_protocol_bug_and_turbo_reports_zero_bugs(self) -> None:
        from scripts.ci import _release_train_turbo_helpers as turbo_helpers

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            pr = _make_pr(720, head_sha=SHA_A)
            stderr_gate = io.StringIO()
            with contextlib.redirect_stderr(stderr_gate):
                act1 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr,
                    comments=[],
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(
                        gate.TransientOwnerReviewError("dispatch failed: 503 service unavailable")
                    ),
                    post_comment_fn=lambda *_a: None,
                )
            self.assertEqual(act1.action, "error")
            self.assertEqual(act1.status, "transient_rolled_back")
            self.assertEqual(act1.verdict, "")
            self.assertEqual(act1.verdict_classification, "transient_rollback")
            self.assertFalse(act1.is_bug)
            self.assertEqual(act1.bug_code, "")
            self.assertEqual(act1.bug_diagnostics, ())
            self.assertIn("transient attempt rolled back", stderr_gate.getvalue())

            # Turbo summary must not count rolled-back transient errors as protocol_bugs or spam ERROR [PROTOCOL_BUG].
            stdout_turbo = io.StringIO()
            stderr_turbo = io.StringIO()
            with contextlib.redirect_stdout(stdout_turbo), contextlib.redirect_stderr(stderr_turbo):
                summary = turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-14",
                    run_main_sync=False,
                    run_owner_gate=True,
                    ensure_repo_fn=lambda _r: Path(td),
                    owner_gate_fn=lambda **_k: [act1],
                    reconcile_protection_fn=lambda *_a, **_k: {"status": "skipped"},
                )
            self.assertEqual(summary["owner_gate"][0]["action"], "error")
            self.assertEqual(summary["owner_gate"][0]["verdict_classification"], "transient_rollback")
            self.assertFalse(summary["owner_gate"][0]["is_bug"])
            self.assertIn("protocol_bugs=0", stdout_turbo.getvalue())
            self.assertIn("transient_rollbacks=1", stdout_turbo.getvalue())
            self.assertNotIn("ERROR [PROTOCOL_BUG]", stderr_turbo.getvalue())

            # 2nd transient error hits rollback cap (released=False) -> fail-closed is_bug=True.
            with contextlib.redirect_stderr(io.StringIO()):
                act2 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr,
                    comments=[],
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(
                        gate.TransientOwnerReviewError("dispatch failed: 503 service unavailable")
                    ),
                    post_comment_fn=lambda *_a: None,
                )
            self.assertEqual(act2.action, "error")
            self.assertEqual(act2.verdict, "UNKNOWN")
            self.assertEqual(act2.verdict_classification, "bug")
            self.assertTrue(act2.is_bug)

            # Explicit rollback failure -> fail-closed is_bug=True.
            pr_fail_rb = _make_pr(721, head_sha=SHA_A)
            with mock.patch.object(gate, "_release_reserved_attempt_on_transient_error", return_value=False), \
                 contextlib.redirect_stderr(io.StringIO()):
                act_fail_rb = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr_fail_rb,
                    comments=[],
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(
                        gate.TransientOwnerReviewError("dispatch failed: timeout")
                    ),
                    post_comment_fn=lambda *_a: None,
                )
            self.assertEqual(act_fail_rb.action, "error")
            self.assertEqual(act_fail_rb.verdict, "UNKNOWN")
            self.assertEqual(act_fail_rb.verdict_classification, "bug")
            self.assertTrue(act_fail_rb.is_bug)

            # Non-transient exception -> fail-closed is_bug=True and turbo counts protocol_bugs=1.
            pr_non_tr = _make_pr(722, head_sha=SHA_A)
            with contextlib.redirect_stderr(io.StringIO()):
                act_non_tr = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr_non_tr,
                    comments=[],
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(
                        RuntimeError("invalid approval payload parse error")
                    ),
                    post_comment_fn=lambda *_a: None,
                )
            self.assertEqual(act_non_tr.action, "error")
            self.assertEqual(act_non_tr.verdict, "UNKNOWN")
            self.assertEqual(act_non_tr.verdict_classification, "bug")
            self.assertTrue(act_non_tr.is_bug)

            stdout_bug = io.StringIO()
            stderr_bug = io.StringIO()
            with contextlib.redirect_stdout(stdout_bug), contextlib.redirect_stderr(stderr_bug):
                turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-14",
                    run_main_sync=False,
                    run_owner_gate=True,
                    ensure_repo_fn=lambda _r: Path(td),
                    owner_gate_fn=lambda **_k: [act_non_tr],
                    reconcile_protection_fn=lambda *_a, **_k: {"status": "skipped"},
                )
            self.assertIn("protocol_bugs=1", stdout_bug.getvalue())
            self.assertIn("ERROR [PROTOCOL_BUG]", stderr_bug.getvalue())

    def test_pre_dispatch_budget_exhausted_before_reservation_is_transient_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            # Run 1 pre-reservation cycle_deadline exhaustion -> transient_rollback, run_number=0.
            pr1 = _make_pr(723, head_sha=SHA_A)
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                pr1,
                comments=[],
                trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=state_path,
                cycle_deadline=100.0,
                clock_fn=lambda: 100.0,
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not dispatch")),
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act1.action, "error")
            self.assertEqual(act1.run_number, 0)
            self.assertEqual(act1.status, "transient_rolled_back")
            self.assertEqual(act1.verdict, "")
            self.assertEqual(act1.verdict_classification, "transient_rollback")
            self.assertFalse(act1.is_bug)
            self.assertEqual(act1.bug_code, "")
            self.assertEqual(act1.bug_diagnostics, ())

            stdout1 = io.StringIO()
            stderr1 = io.StringIO()
            with contextlib.redirect_stdout(stdout1), contextlib.redirect_stderr(stderr1):
                turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-14",
                    run_main_sync=False,
                    run_owner_gate=True,
                    ensure_repo_fn=lambda _r: Path(td),
                    owner_gate_fn=lambda **_k: [act1],
                    reconcile_protection_fn=lambda *_a, **_k: {"status": "skipped"},
                )
            self.assertIn("protocol_bugs=0", stdout1.getvalue())
            self.assertIn("transient_rollbacks=1", stdout1.getvalue())
            self.assertNotIn("ERROR [PROTOCOL_BUG]", stderr1.getvalue())

            # Run 2 pre-reservation cycle_deadline exhaustion -> transient_rollback, run_number=1.
            pr2 = _make_pr(724, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments_run2 = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []
            act2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                pr2,
                comments=comments_run2,
                trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=state_path,
                cycle_deadline=100.0,
                clock_fn=lambda: 100.0,
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not dispatch")),
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act2.action, "error")
            self.assertEqual(act2.run_number, 1)
            self.assertEqual(act2.status, "transient_rolled_back")
            self.assertEqual(act2.verdict, "")
            self.assertEqual(act2.verdict_classification, "transient_rollback")
            self.assertFalse(act2.is_bug)
            self.assertEqual(removed_labels, [])

            stdout2 = io.StringIO()
            stderr2 = io.StringIO()
            with contextlib.redirect_stdout(stdout2), contextlib.redirect_stderr(stderr2):
                turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-14",
                    run_main_sync=False,
                    run_owner_gate=True,
                    ensure_repo_fn=lambda _r: Path(td),
                    owner_gate_fn=lambda **_k: [act2],
                    reconcile_protection_fn=lambda *_a, **_k: {"status": "skipped"},
                )
            self.assertIn("protocol_bugs=0", stdout2.getvalue())
            self.assertIn("transient_rollbacks=1", stdout2.getvalue())
            self.assertNotIn("ERROR [PROTOCOL_BUG]", stderr2.getvalue())

    def test_run2_transient_rollback_preserves_retry_label_and_not_bug(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            pr = _make_pr(725, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            removed_labels: list[int] = []
            with contextlib.redirect_stderr(io.StringIO()):
                act = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr,
                    comments=comments,
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(
                        gate.TransientOwnerReviewError("dispatch failed: 503 service unavailable")
                    ),
                    post_comment_fn=lambda *_a: None,
                    remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                )
            self.assertEqual(act.action, "error")
            self.assertEqual(act.run_number, 1)
            self.assertEqual(act.status, "transient_rolled_back")
            self.assertEqual(act.verdict, "")
            self.assertEqual(act.verdict_classification, "transient_rollback")
            self.assertFalse(act.is_bug)
            self.assertEqual(removed_labels, [])

    def test_turbo_owner_gate_mixed_batch_counts_protocol_bugs_and_transient_rollbacks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            act_tr = gate._make_transient_rollback_action(
                726, SHA_A, gate.TransientOwnerReviewError("dispatch failed: 503"), run_number=0,
            )
            act_bug = gate._make_unexpected_error_action(
                727, SHA_B, RuntimeError("unexpected parser failure"), run_number=0,
            )
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                summary = turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-14",
                    run_main_sync=False,
                    run_owner_gate=True,
                    ensure_repo_fn=lambda _r: Path(td),
                    owner_gate_fn=lambda **_k: [act_tr, act_bug],
                    reconcile_protection_fn=lambda *_a, **_k: {"status": "skipped"},
                )
            self.assertEqual(len(summary["owner_gate"]), 2)
            self.assertFalse(summary["owner_gate"][0]["is_bug"])
            self.assertEqual(summary["owner_gate"][0]["verdict_classification"], "transient_rollback")
            self.assertTrue(summary["owner_gate"][1]["is_bug"])
            self.assertEqual(summary["owner_gate"][1]["verdict_classification"], "bug")
            self.assertIn("protocol_bugs=1", stdout_buf.getvalue())
            self.assertIn("transient_rollbacks=1", stdout_buf.getvalue())
            self.assertIn("ERROR [PROTOCOL_BUG]", stderr_buf.getvalue())
            self.assertNotIn("reconcile failed", stderr_buf.getvalue())
            self.assertNotIn("gh api", stderr_buf.getvalue())



class CrossHeadMaxRunsIsolationTests(unittest.TestCase):
    def test_new_head_sha_gets_fresh_max_runs_quota_while_preserving_old_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempt_state.json"
            repo = "oahcom/AiMemoryBrainArchitecture"
            pr = 4187
            head_old = "a" * 40
            head_new = "b" * 40

            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 1, head_old,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            state_mod.mark_attempt_outcome_with_lock(
                state_path, repo, pr, 1, head_old,
                outcome_status="failed_terminal", lock_fn=lambda *_a, **_k: contextlib.nullcontext(),
            )
            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 2, head_old,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            state_mod.mark_attempt_outcome_with_lock(
                state_path, repo, pr, 2, head_old,
                outcome_status="failed_terminal", lock_fn=lambda *_a, **_k: contextlib.nullcontext(),
            )
            self.assertFalse(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 3, head_old,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )

            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 1, head_new,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            state_mod.mark_attempt_outcome_with_lock(
                state_path, repo, pr, 1, head_new,
                outcome_status="failed_terminal", lock_fn=lambda *_a, **_k: contextlib.nullcontext(),
            )
            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 2, head_new,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            self.assertFalse(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 3, head_new,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )

            saved = json.loads(state_path.read_text(encoding="utf-8"))
            entries = saved[f"{repo.lower()}#{pr}"]
            self.assertEqual(len(entries), 4)
            self.assertEqual(sum(1 for e in entries if e["head"] == head_old), 2)
            self.assertEqual(sum(1 for e in entries if e["head"] == head_new), 2)

    def test_corrupt_entries_and_empty_head_fail_closed_and_case_insensitive_head(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempt_state.json"
            repo = "oahcom/AiMemoryBrainArchitecture"
            pr = 4187
            head_lower = "c" * 40
            head_upper = "C" * 40

            # Empty head_sha fails closed
            self.assertFalse(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 1, "   ",
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )

            # Mixed-case head_sha shares the same per-head quota
            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 1, head_lower,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 2, head_upper,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            self.assertFalse(
                state_mod.try_reserve_attempt_with_lock(
                    state_path, repo, pr, 3, head_lower,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )

            # Corrupt entry (missing head) fails closed
            corrupt_path = Path(td) / "corrupt.json"
            corrupt_path.write_text(json.dumps({f"{repo.lower()}#{pr}": [{"run": 1}]}), encoding="utf-8")
            self.assertFalse(
                state_mod.try_reserve_attempt_with_lock(
                    corrupt_path, repo, pr, 2, head_lower,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )

            # Per-PR total cap prevents unbounded cross-head state growth
            cap_path = Path(td) / "cap.json"
            for idx in range(20):
                h = f"{idx:040x}"
                self.assertTrue(
                    state_mod.try_reserve_attempt_with_lock(
                        cap_path, repo, pr, 1, h,
                        lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                    )
                )
            self.assertFalse(
                state_mod.try_reserve_attempt_with_lock(
                    cap_path, repo, pr, 1, "f" * 40,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )

    def test_corrupt_entry_alongside_stale_same_entry_fails_closed_and_whitespace_roundtrips(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = "oahcom/AiMemoryBrainArchitecture"
            pr = 4187
            head_sha = "d" * 40
            corrupt_path = Path(td) / "corrupt_stale.json"
            corrupt_path.write_text(
                json.dumps({
                    f"{repo.lower()}#{pr}": [{"run": 1, "head": head_sha}, {"run": 2}],
                    "_attempt_meta": {f"{repo.lower()}#{pr}:1:{head_sha}": {"status": "in_flight", "pid": 999999999, "reserved_at": 1.0}},
                }),
                encoding="utf-8",
            )
            self.assertFalse(
                state_mod.try_reserve_attempt_with_lock(
                    corrupt_path, repo, pr, 1, head_sha,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )

            # Whitespace-padded head_sha round-trips cleanly through mark_attempt_outcome_with_lock and release_reserved_attempt_with_lock
            ws_path = Path(td) / "ws.json"
            padded = f"  {head_sha.upper()}  "
            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    ws_path, repo, pr, 1, padded,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            state_mod.mark_attempt_outcome_with_lock(
                ws_path, repo, pr, 1, padded,
                outcome_status="completed", lock_fn=lambda *_a, **_k: contextlib.nullcontext(),
            )
            saved = json.loads(ws_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["_attempt_meta"][f"{repo.lower()}#{pr}:1:{head_sha}"]["status"], "completed")
            self.assertTrue(
                state_mod.release_reserved_attempt_with_lock(
                    ws_path, repo, pr, 1, padded,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(),
                )
            )

    def test_transient_rollback_whitespace_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = "oahcom/AiMemoryBrainArchitecture"
            pr = 4187
            head_sha = "e" * 40
            ws_path = Path(td) / "ws_tr.json"
            padded = f" {head_sha.upper()} "
            self.assertTrue(
                state_mod.try_reserve_attempt_with_lock(
                    ws_path, repo, pr, 1, padded,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(), max_runs=2,
                )
            )
            self.assertTrue(
                state_mod.release_reserved_attempt_on_transient_error_with_lock(
                    ws_path, repo, pr, 1, padded,
                    lock_fn=lambda *_a, **_k: contextlib.nullcontext(),
                )
            )



if __name__ == "__main__":
    unittest.main()
