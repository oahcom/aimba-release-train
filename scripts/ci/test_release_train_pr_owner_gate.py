#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_pr_owner_gate.py and governance hooks."""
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
from scripts.ci import pr_preflight_cli
from scripts.ci import release_train_github as rt_gh
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci import release_train_turbo as turbo

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
SHA_D = "d" * 40
BASE_SHA = "1" * 40
MAIN_SHA = "9" * 40


def _make_pr(
    number: int = 101,
    *,
    base: str = "release/2026-12-13",
    head: str = "feat/demo",
    head_sha: str = SHA_A,
    is_draft: bool = False,
    is_cross_repo: bool = False,
    author: str = "dev-user",
    labels: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"PR #{number}",
        "baseRefName": base,
        "baseRefOid": BASE_SHA,
        "headRefName": head,
        "headRefOid": head_sha,
        "isDraft": is_draft,
        "isCrossRepository": is_cross_repo,
        "author": {"login": author},
        "labels": [{"name": lbl} for lbl in (labels or [])],
    }


def _comment(
    body: str, *, login: str = "oahcom", assoc: str = "OWNER", created_at: str = "2026-12-13T10:00:00Z",
) -> dict[str, Any]:
    return {"body": body, "author": {"login": login}, "authorAssociation": assoc, "createdAt": created_at}


class TestOwnerGateEligibilityAndReceipts(unittest.TestCase):
    def test_eligibility_filters_draft_invalid_date_and_only_trusted_sync_pr(self) -> None:
        trusted = frozenset({"oahcom"})
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(), active_release_branch="release/2026-12-13", trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(is_draft=True), trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="main"), trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="hotfix/2026-12-13"), trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="release/2026-02-30"), trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13", author="oahcom"), trusted_logins=trusted))
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13", author="dev-user"), trusted_logins=trusted))
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13", author="oahcom", is_cross_repo=True), trusted_logins=trusted))

    def test_receipt_parsing_strict_protocol_and_markdown_hardening(self) -> None:
        trusted = gate.resolve_trusted_logins(["oahcom"])
        r1 = gate.format_owner_gate_receipt(1, SHA_A, "passed")
        upper_head_r2 = f"<!-- aimba-owner-gate: run=2/2 head={SHA_B.upper()} status=auto_bypassed -->"
        bad_case_status = f"<!-- aimba-owner-gate: run=1/2 head={SHA_A} status=PASSED -->"
        bad_case_tag = f"<!-- AIMBA-OWNER-GATE: run=1/2 head={SHA_A} status=passed -->"
        comments = [
            _comment(r1, login="some-member", assoc="MEMBER"),
            _comment(bad_case_status, login="oahcom"),
            _comment(bad_case_tag, login="oahcom"),
            # Unclosed fence, indented code block (4 spaces & tab), blockquote + lazy continuation!
            _comment(f"```\n{r1}\n", login="oahcom"),
            _comment(f"    {r1}\r\n\t{r1}\r\n> quote\r\n{r1}", login="oahcom"),
            # Valid standalone receipt with uppercase hex head -> accepted and lowercased.
            _comment(f"~~~txt\n{r1}\n~~~~\n{upper_head_r2}\r\nDetails", login="oahcom"),
        ]
        parsed = gate.parse_trusted_receipts(comments, trusted_logins=trusted)
        self.assertEqual(len(parsed), 1)
        self.assertEqual((parsed[0].run, parsed[0].head, parsed[0].status), (2, SHA_B, "auto_bypassed"))


class TestOwnerGateStateMachineAndContracts(unittest.TestCase):
    def test_already_passed_never_reruns_failures_after_receipt_timestamp(self) -> None:
        rerun_calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "run", "list"]:
                payload = [
                    # Run failed AFTER receipt at 10:00:00Z (e.g. BMCP/GOV-DOC failure) -> 0 reruns!
                    {"databaseId": 300, "conclusion": "failure", "status": "completed", "createdAt": "2026-12-13T10:05:00Z"},
                ]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            rerun_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "passed"), created_at="2026-12-13T10:00:00Z")]
        with mock.patch("subprocess.run", side_effect=_fake_run):
            act = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(105, head_sha=SHA_A),
                comments=comments, trusted_logins=frozenset({"oahcom"}),
            )
        self.assertEqual(act.action, "already_passed")
        self.assertEqual(rerun_calls, [])

        # Run failed STRICTLY BEFORE receipt at 10:00:00Z -> triggers 1 compensation rerun!
        def _fake_run_before(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "run", "list"]:
                payload = [{"databaseId": 299, "conclusion": "failure", "status": "completed", "createdAt": "2026-12-13T09:55:00Z"}]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            rerun_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("subprocess.run", side_effect=_fake_run_before):
            gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(105, head_sha=SHA_A),
                comments=comments, trusted_logins=frozenset({"oahcom"}),
            )
        self.assertEqual(rerun_calls, [["gh", "run", "rerun", "299", "--repo", "oahcom/AiMemoryBrainArchitecture", "--failed"]])

    def test_run1_passed_isolates_rerun_exception(self) -> None:
        posted: list[tuple[int, str]] = []
        with tempfile.TemporaryDirectory() as td:
            act = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(101, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=Path(td) / "attempts.json",
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                post_comment_fn=lambda _r, n, b: posted.append((n, b)),
                rerun_pr_gate_fn=lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("rerun boom")),
            )
        self.assertEqual(act.action, "reviewed_run1")
        self.assertEqual(len(posted), 1)

    def test_cap_reached_same_head_waits_and_auto_bypassed_never_spams(self) -> None:
        ai_calls: list[int] = []
        posted: list[str] = []
        comments = [
            _comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested")),
            _comment(gate.format_owner_gate_receipt(2, SHA_B, "changes_requested")),
            _comment("/owner-review", login="dev-user", assoc="NONE"),
        ]
        act_same = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_B),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
        )
        self.assertEqual(act_same.action, "waiting_for_new_commit")
        self.assertEqual(posted, [])

        act_new = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_C),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: 1,
        )
        self.assertEqual(act_new.action, "auto_bypassed")
        self.assertEqual(len(posted), 1)

        comments.append(_comment(posted[0]))
        act_same_bypassed = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_C),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
        )
        self.assertEqual(act_same_bypassed.action, "already_bypassed")
        self.assertEqual(len(posted), 1)

        act_after = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_D),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
        )
        self.assertEqual(act_after.action, "awaiting_explicit_retry")
        self.assertEqual(len(posted), 1)
        self.assertEqual(ai_calls, [])

    def test_stale_passed_head_without_retry_skips_and_blocks_auto_merge(self) -> None:
        ai_calls: list[int] = []
        posted: list[str] = []
        rerun_calls: list[tuple[str, int]] = []
        auto_merge_calls: list[int] = []
        comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "passed"), created_at="2026-12-14T09:00:00Z")]
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            act = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(4187, head_sha=SHA_B),
                comments=comments, trusted_logins=frozenset({"oahcom"}),
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda _r, _n, b: posted.append(b),
                rerun_pr_gate_fn=lambda _r, _h, n, **_k: (rerun_calls.append((_h, n)), 0)[1],
            )
        self.assertEqual(act.action, "awaiting_explicit_retry")
        self.assertEqual(act.run_number, 1)
        self.assertEqual(act.status, "passed")
        self.assertEqual(ai_calls, [])
        self.assertEqual(posted, [])
        self.assertEqual(rerun_calls, [])
        self.assertIn("STALE_HEAD_AWAITING_RETRY", stderr_buf.getvalue())

        pre_existing_cmd_comments = [
            _comment("/owner-review", login="dev-user", assoc="NONE", created_at="2026-12-14T08:00:00Z"),
            _comment(gate.format_owner_gate_receipt(1, SHA_A, "passed"), created_at="2026-12-14T09:00:00Z"),
        ]
        act_pre_cmd = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(4187, head_sha=SHA_B),
            comments=pre_existing_cmd_comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda _r, _h, n, **_k: (rerun_calls.append((_h, n)), 0)[1],
        )
        self.assertEqual(act_pre_cmd.action, "awaiting_explicit_retry")
        self.assertEqual(ai_calls, [])

        actions = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            trusted_logins=["oahcom"],
            auto_squash_merge=True,
            list_prs_fn=lambda *_a: [_make_pr(4187, head_sha=SHA_B, labels=["ready-for-release"])],
            get_comments_fn=lambda *_a: comments,
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            auto_merge_fn=lambda *_a, **_k: (auto_merge_calls.append(1), None)[1],
        )
        self.assertEqual([(a.pr_number, a.action) for a in actions], [(4187, "awaiting_explicit_retry")])
        self.assertEqual(auto_merge_calls, [])
        self.assertEqual(ai_calls, [])

    def test_stale_passed_head_with_explicit_retry_runs_next_run_and_enforces_cap(self) -> None:
        ai_calls: list[int] = []
        _td = tempfile.TemporaryDirectory()
        self.addCleanup(_td.cleanup)
        posted: list[str] = []
        removed_labels: list[int] = []
        comments_with_cmd = [
            _comment(gate.format_owner_gate_receipt(1, SHA_A, "passed"), created_at="2026-12-14T09:00:00Z"),
            _comment("/owner-review", login="dev-user", assoc="NONE", created_at="2026-12-14T10:00:00Z"),
        ]
        act_cmd = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(4187, head_sha=SHA_B),
            comments=comments_with_cmd, trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(_td.name) / "attempts_1.json",
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed", "ok"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
            remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
        )
        self.assertEqual(act_cmd.action, "reviewed_run2")
        self.assertEqual(act_cmd.run_number, 2)
        self.assertEqual(act_cmd.status, "passed")
        self.assertEqual(ai_calls, [1])
        self.assertEqual(len(posted), 1)
        self.assertIn(f"run=2/2 head={SHA_B} status=passed", posted[0])
        self.assertEqual(removed_labels, [])

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            key = "oahcom/aimemorybrainarchitecture#4187"
            state_path.write_text(json.dumps({
                key: [{"run": 1, "head": SHA_A}],
                "_attempt_meta": {f"{key}:1:{SHA_A}": {"status": "completed", "pid": 1, "reserved_at": 1.0}},
            }), encoding="utf-8")
            posted_lbl: list[str] = []
            removed_lbl: list[int] = []
            comments_only_old = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "passed"))]
            act_lbl = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                _make_pr(4187, head_sha=SHA_B, labels=[gate.RETRY_LABEL]),
                comments=comments_only_old, trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                post_comment_fn=lambda _r, _n, b: posted_lbl.append(b),
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_lbl.append(n),
            )
            self.assertEqual(act_lbl.action, "reviewed_run2")
            self.assertEqual(act_lbl.run_number, 2)
            self.assertIn(f"run=2/2 head={SHA_B} status=passed", posted_lbl[0])
            self.assertEqual(removed_lbl, [4187])

            removed_transient: list[int] = []
            act_transient = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                _make_pr(4187, head_sha=SHA_C, labels=[gate.RETRY_LABEL]),
                comments=comments_only_old, trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=Path(_td.name) / "attempts_2.json",
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(gate.TransientOwnerReviewError("429")),
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_transient.append(n),
            )
            self.assertEqual(act_transient.action, "error")
            self.assertEqual(removed_transient, [])

            removed_budget: list[int] = []
            act_budget = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                _make_pr(4187, head_sha=SHA_C, labels=[gate.RETRY_LABEL]),
                comments=comments_only_old, trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=Path(_td.name) / "attempts_3.json",
                cycle_deadline=10.0, clock_fn=lambda: 10.0,
                run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed"),
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_budget.append(n),
            )
            self.assertEqual(act_budget.action, "error")
            self.assertEqual(removed_budget, [])

            removed_exc: list[int] = []
            act_exc = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                _make_pr(4187, head_sha=SHA_C, labels=[gate.RETRY_LABEL]),
                comments=comments_only_old, trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=Path(_td.name) / "attempts_4.json",
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("unexpected boom")),
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_exc.append(n),
            )
            self.assertEqual(act_exc.action, "error")
            self.assertEqual(removed_exc, [4187])

            # New head_sha SHA_C must NOT be blocked by historical SHA_A/SHA_B attempts in state_path
            ai_new_head: list[int] = []
            removed_new_head: list[int] = []
            act_new_head = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                _make_pr(4187, head_sha=SHA_C, labels=[gate.RETRY_LABEL]),
                comments=comments_only_old, trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_new_head.append(1), gate.OwnerReviewOutcome("passed", "verified new head"))[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_new_head.append(n),
            )
            self.assertEqual(act_new_head.action, "reviewed_run2")
            self.assertEqual(ai_new_head, [1])
            self.assertEqual(removed_new_head, [4187])

            # Same head_sha SHA_C reaching max_runs=2 must still fail closed as attempt_already_recorded
            state_data = json.loads(state_path.read_text(encoding="utf-8"))
            state_data["oahcom/aimemorybrainarchitecture#4187"].append({"run": 99, "head": SHA_C})
            state_path.write_text(json.dumps(state_data), encoding="utf-8")
            ai_capped: list[int] = []
            removed_capped: list[int] = []
            act_capped = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                _make_pr(4187, head_sha=SHA_C, labels=[gate.RETRY_LABEL]),
                comments=comments_only_old, trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_capped.append(1), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_capped.append(n),
            )
            self.assertEqual(act_capped.action, "attempt_already_recorded")
            self.assertEqual(ai_capped, [])
            self.assertEqual(removed_capped, [])

        ai_run2_cap: list[int] = []
        posted_run2_cap: list[str] = []
        removed_run2_cap: list[int] = []
        comments_run2 = [
            _comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested")),
            _comment(gate.format_owner_gate_receipt(2, SHA_B, "passed")),
        ]
        rerun_run2_cap: list[int] = []
        act_run2_cap = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(4187, head_sha=SHA_C, labels=[gate.RETRY_LABEL]),
            comments=comments_run2, trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(_td.name) / "attempts_5.json",
            run_owner_review_fn=lambda *_a, **_k: (ai_run2_cap.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted_run2_cap.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: (rerun_run2_cap.append(1), 0)[1],
            remove_retry_label_fn=lambda _r, n: removed_run2_cap.append(n),
        )
        self.assertEqual(act_run2_cap.action, "auto_bypassed")
        self.assertEqual(act_run2_cap.run_number, 2)
        self.assertEqual(act_run2_cap.status, "auto_bypassed")
        self.assertEqual(ai_run2_cap, [])
        self.assertEqual(len(posted_run2_cap), 1)
        self.assertIn(f"run=2/2 head={SHA_C} status=auto_bypassed", posted_run2_cap[0])
        self.assertEqual(rerun_run2_cap, [1])
        self.assertEqual(removed_run2_cap, [4187])

        ai_no_retry_cap: list[int] = []
        auto_merge_cap: list[int] = []
        scan_cap = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            trusted_logins=["oahcom"],
            auto_squash_merge=True,
            list_prs_fn=lambda *_a: [_make_pr(4187, head_sha=SHA_C, labels=["ready-for-release"])],
            get_comments_fn=lambda *_a: comments_run2,
            run_owner_review_fn=lambda *_a, **_k: (ai_no_retry_cap.append(1), gate.OwnerReviewOutcome("passed"))[1],
            auto_merge_fn=lambda *_a, **_k: (auto_merge_cap.append(1), None)[1],
        )
        self.assertEqual([(a.pr_number, a.action) for a in scan_cap], [(4187, "attempt_already_recorded")])
        self.assertEqual(ai_no_retry_cap, [])
        self.assertEqual(auto_merge_cap, [])

        posted_cr: list[str] = []
        rerun_cr: list[int] = []
        act_cr = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(4187, head_sha=SHA_B, labels=[gate.RETRY_LABEL]),
            comments=comments_with_cmd[:1], trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(_td.name) / "attempts_6.json",
            run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("changes_requested", "needs fix"),
            post_comment_fn=lambda _r, _n, b: posted_cr.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: (rerun_cr.append(1), 0)[1],
            remove_retry_label_fn=lambda _r, _n: None,
        )
        self.assertEqual(act_cr.action, "reviewed_run2")
        self.assertEqual(act_cr.status, "changes_requested")
        self.assertIn(f"run=2/2 head={SHA_B} status=changes_requested", posted_cr[0])
        self.assertEqual(rerun_cr, [])

    def test_stale_auto_bypassed_head_requires_explicit_retry_and_unblocks_new_head(self) -> None:
        ai_calls: list[int] = []
        posted: list[str] = []
        removed: list[int] = []
        comments_run2 = [_comment(gate.format_owner_gate_receipt(2, SHA_A, "auto_bypassed"))]
        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            act_no_retry = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(4188, head_sha=SHA_B),
                comments=comments_run2, trusted_logins=frozenset({"oahcom"}),
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda _r, _n, b: posted.append(b),
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed.append(n),
            )
        self.assertEqual(act_no_retry.action, "awaiting_explicit_retry")
        self.assertIn("STALE_HEAD_AWAITING_RETRY", stderr_buf.getvalue())
        self.assertEqual(ai_calls, [])
        self.assertEqual(posted, [])
        self.assertEqual(removed, [])

        rerun_retry: list[int] = []
        act_retry_run2 = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(4188, head_sha=SHA_B, labels=[gate.RETRY_LABEL]),
            comments=comments_run2, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: (rerun_retry.append(1), 0)[1],
            remove_retry_label_fn=lambda _r, n: removed.append(n),
        )
        self.assertEqual(act_retry_run2.action, "auto_bypassed")
        self.assertEqual(ai_calls, [])
        self.assertEqual(len(posted), 1)
        self.assertIn(f"run=2/2 head={SHA_B} status=auto_bypassed", posted[0])
        self.assertEqual(rerun_retry, [1])
        self.assertEqual(removed, [4188])

        removed_run1: list[int] = []
        posted_run1: list[str] = []
        comments_run1 = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "auto_bypassed"))]
        with tempfile.TemporaryDirectory() as _td:
            act_retry_run1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(4188, head_sha=SHA_B, labels=[gate.RETRY_LABEL]),
                comments=comments_run1, trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=Path(_td) / "attempts.json",
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda _r, _n, b: posted_run1.append(b),
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_run1.append(n),
            )
        self.assertEqual(act_retry_run1.action, "reviewed_run2")
        self.assertEqual(ai_calls, [1])
        self.assertEqual(len(posted_run1), 1)
        self.assertIn(f"run=2/2 head={SHA_B} status=passed", posted_run1[0])
        self.assertEqual(removed_run1, [4188])

        removed_comment_only: list[int] = []
        auto_merge_calls: list[int] = []
        ai_calls.clear()
        comments_with_cmd = comments_run2 + [_comment("/owner-review", login="random-bystander", assoc="NONE")]
        actions_scan = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            trusted_logins=["oahcom"],
            auto_squash_merge=True,
            list_prs_fn=lambda *_a: [_make_pr(4188, head_sha=SHA_B, labels=["ready-for-release"])],
            get_comments_fn=lambda *_a: comments_with_cmd,
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            remove_retry_label_fn=lambda _r, n: removed_comment_only.append(n),
            auto_merge_fn=lambda *_a, **_k: (auto_merge_calls.append(1), None)[1],
        )
        self.assertEqual([(a.pr_number, a.action) for a in actions_scan], [(4188, "awaiting_explicit_retry")])
        self.assertEqual(removed_comment_only, [])
        self.assertEqual(auto_merge_calls, [])
        self.assertEqual(ai_calls, [])

        removed_fail: list[int] = []
        with self.assertRaisesRegex(RuntimeError, "post failed"):
            gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(4188, head_sha=SHA_B, labels=[gate.RETRY_LABEL]),
                comments=comments_run2, trusted_logins=frozenset({"oahcom"}),
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: (_ for _ in ()).throw(RuntimeError("post failed")),
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda _r, n: removed_fail.append(n),
            )
        self.assertEqual(removed_fail, [])

    def test_default_run_owner_review_fetches_fork_pr_ref_and_paginated_files(self) -> None:
        captured: dict[str, Any] = {"cmds": []}

        def _fake_subproc(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            captured["cmds"].append(list(cmd))
            if cmd[:2] == ["git", "fetch"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
            if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "docs/a.md"}], [{"filename": "docs/b.md"}]]), "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def _fake_plan(**kw: Any) -> dict[str, Any]:
            captured["changed_files"] = kw["changed_files"]
            return {"base_sha": BASE_SHA, "head_sha": SHA_A, "chief_owner": "A", "prompts": {"owner_A": {"owner": "A", "prompt": "p"}}}

        def _fake_dispatch(plan: dict[str, Any], *, eval_cmd: str, expected_main_sha: str | None = None, **_kw: Any) -> dict[str, Any]:
            captured["expected_main_sha"] = expected_main_sha
            return {"owner_A": {"returncode": 0, "validation_ok": True, "verdict": "APPROVE", "summary": "ok"}}

        with tempfile.TemporaryDirectory() as td:
            target_repo = Path(td) / "aimba"
            target_repo.mkdir()
            with mock.patch("subprocess.run", side_effect=_fake_subproc), \
                 mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan), \
                 mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts", side_effect=_fake_dispatch):
                out = gate._default_run_owner_review(
                    "oahcom/AiMemoryBrainArchitecture", _make_pr(301, head_sha=SHA_A, is_cross_repo=True),
                    eval_cmd="echo ok", repo_root=target_repo,
                )
        self.assertEqual(out.status, "passed")
        self.assertIn("refs/pull/301/head", captured["cmds"][0])
        self.assertEqual(captured["changed_files"], ["docs/a.md", "docs/b.md"])
        self.assertEqual(captured["expected_main_sha"], MAIN_SHA)

    def test_git_auth_dedup_and_turbo_hook_repo_failure_and_wait_modes(self) -> None:
        # build_github_git_env deduplicates existing extraheader and sets credential.helper="".
        env = rt_gh.build_github_git_env({
            "GH_TOKEN": "ghp_test_tok",
            "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": "AUTHORIZATION: basic stale",
            "GIT_CONFIG_KEY_1": "core.autocrlf",
            "GIT_CONFIG_VALUE_1": "false",
        })
        keys = [env[f"GIT_CONFIG_KEY_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))]
        self.assertEqual(keys.count("http.https://github.com/.extraheader"), 1)
        self.assertIn("credential.helper", keys)
        self.assertIn("core.autocrlf", keys)

        # P1-1: ensure_repo_fn failure MUST skip owner_gate_fn (never fall back to ART repo!).
        owner_gate_called: list[int] = []
        res_fail = turbo_helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture", cst_date="2026-12-13",
            ensure_repo_fn=lambda _r: (_ for _ in ()).throw(RuntimeError("clone failed")),
            owner_gate_fn=lambda **_k: (owner_gate_called.append(1), [])[1],
        )
        self.assertTrue(res_fail["main_sync_blocked"])
        self.assertEqual(res_fail["main_sync_wait_mode"], "permanent")
        self.assertEqual(res_fail["owner_gate"]["action"], "owner_gate_skipped_no_repo_dir")
        self.assertEqual(owner_gate_called, [])

        # P1-2: pr_pending uses short backoff wait_main_sync_pending and blocks promotion!
        cycle_called: list[int] = []
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture", release_train_cmd=["true"],
            lock_file="/tmp/nonexistent-turbo-test.lock",
            idle_poll_seconds=12.0, permanent_poll_seconds=66.0,
            fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                cst_date=d, main_sha=SHA_A, today_branch=f"release/{d}", today_branch_sha=SHA_A, eligible_prs=(1,),
            ),
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            run_cycle_fn=lambda _cmd, _d: (cycle_called.append(1), (0, '{"status":"idle"}', ""))[1],
            pre_cycle_hooks_fn=lambda _d: {"main_sync": {"action": "pr_pending"}, "main_sync_blocked": True, "main_sync_wait_mode": "waiting"},
        )
        act_wait, delay_wait = sup.run_once()
        self.assertEqual((act_wait, delay_wait), ("wait_main_sync_pending", 12.0))
        self.assertEqual(cycle_called, [])


    def test_rerun_uses_started_at_for_parallel_run_and_prevents_rerun_loop(self) -> None:
        # P1-2 (b): createdAt < receipt < startedAt (already rerun after receipt) -> 0 reruns.
        receipt_ts = "2026-12-13T10:02:00Z"
        rerun_calls: list[list[str]] = []

        def _fake_after(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "run", "list"]:
                payload = [{
                    "databaseId": 555, "conclusion": "failure", "status": "completed",
                    "createdAt": "2026-12-13T10:00:00Z",
                    "startedAt": "2026-12-13T10:03:00Z",
                    "updatedAt": "2026-12-13T10:05:00Z",
                }]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            rerun_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("subprocess.run", side_effect=_fake_after):
            self.assertEqual(gate._default_rerun_failed_pr_gate("oahcom/AiMemoryBrainArchitecture", SHA_A, only_before_created_at=receipt_ts), 0)
        self.assertEqual(rerun_calls, [])

        # P1-2 (a): startedAt < receipt < updatedAt (parallel run finished after receipt) -> 1 compensation rerun!
        def _fake_parallel(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "run", "list"]:
                payload = [{
                    "databaseId": 556, "conclusion": "failure", "status": "completed",
                    "createdAt": "2026-12-13T10:00:00Z",
                    "startedAt": "2026-12-13T10:00:10Z",
                    "updatedAt": "2026-12-13T10:04:00Z",
                }]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            rerun_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("subprocess.run", side_effect=_fake_parallel):
            self.assertEqual(gate._default_rerun_failed_pr_gate("oahcom/AiMemoryBrainArchitecture", SHA_A, only_before_created_at=receipt_ts), 1)
        self.assertEqual(len(rerun_calls), 1)

    def test_markdown_strip_aligned_with_aimba_edge_cases(self) -> None:
        # P2-3: Empty `>` line does NOT swallow following prose; `# Heading` breaks blockquote; 4-space in paragraph kept.
        receipt = gate.format_owner_gate_receipt(1, SHA_A, "passed")
        body_empty_bq = f">\n{receipt}"
        self.assertIn(receipt, gate.strip_markdown_non_prose(body_empty_bq))

        body_bq_break = f"> quoted text\n# Heading\n{receipt}"
        self.assertIn(receipt, gate.strip_markdown_non_prose(body_bq_break))

        body_para_indent = f"normal paragraph line\n    {receipt}"
        self.assertIn(receipt, gate.strip_markdown_non_prose(body_para_indent))

        body_code_indent = f"\n    {receipt}"
        self.assertNotIn(receipt, gate.strip_markdown_non_prose(body_code_indent))


    def test_persistent_attempt_idempotency_prevents_retry_loop_on_error_and_cleans_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            ai_calls: list[int] = []
            removed_labels: list[int] = []

            # Cycle 1 (Run 1): run_owner_review_fn times out -> reservation rolled back so next cycle can retry.
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(401, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (
                    ai_calls.append(1),
                    (_ for _ in ()).throw(subprocess.TimeoutExpired(cmd="eval", timeout=900)),
                )[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act1.action, "error")
            self.assertEqual(len(ai_calls), 1)

            # Cycle 2 (Run 1): rolled-back timeout allows retry and succeeds.
            act2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(401, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(2), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )
            self.assertEqual(act2.action, "reviewed_run1")
            self.assertEqual(len(ai_calls), 2)

            # Cycle 2b (Run 1): completed review remains idempotently persisted even with empty comments -> 0 AI calls!
            act2b = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(401, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(22), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act2b.action, "attempt_already_recorded")
            self.assertEqual(len(ai_calls), 2)

            # Cycle 3 (Run 2): post_comment_fn raises -> retry label STILL removed in finally, attempt recorded!
            pr_run2 = _make_pr(402, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments_run2 = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            with self.assertRaises(RuntimeError):
                gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr_run2,
                    comments=comments_run2, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(3), gate.OwnerReviewOutcome("passed"))[1],
                    post_comment_fn=lambda *_a: (_ for _ in ()).throw(RuntimeError("comment 502")),
                    remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                )
            self.assertEqual(removed_labels, [402])
            self.assertEqual(len(ai_calls), 3)

            # Cycle 4 (Run 2): next cycle sees persisted attempt -> 0 AI calls!
            act4 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr_run2,
                comments=comments_run2, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(4), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act4.action, "attempt_already_recorded")
            self.assertEqual(len(ai_calls), 3)


    def test_corrupt_attempt_state_fails_closed_and_non_int_run_and_oserror_cleans_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            corrupt_path = Path(td) / "corrupt.json"
            corrupt_path.write_text("{not valid json", encoding="utf-8")
            ai_calls: list[int] = []
            act = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(410, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=corrupt_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            )
            self.assertEqual(act.action, "attempt_already_recorded")
            self.assertEqual(ai_calls, [])

            # Non-integer run field in state file must NOT crash.
            bad_run_path = Path(td) / "bad_run.json"
            bad_run_path.write_text(json.dumps({"oahcom/aimemorybrainarchitecture#411": [{"run": "oops", "head": SHA_A}]}), encoding="utf-8")
            self.assertTrue(gate._try_reserve_attempt(bad_run_path, "oahcom/AiMemoryBrainArchitecture", 411, 1, SHA_A))

            # Run 2: OSError from _try_reserve_attempt MUST still clean owner-review-retry in finally!
            removed: list[int] = []
            pr_run2 = _make_pr(412, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments_run2 = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            with mock.patch.object(gate, "_try_reserve_attempt", side_effect=OSError("read-only fs")):
                with self.assertRaises(OSError):
                    gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture", pr_run2,
                        comments=comments_run2, trusted_logins=frozenset({"oahcom"}),
                        attempt_state_path=Path(td) / "ro.json",
                        remove_retry_label_fn=lambda _r, n: removed.append(n),
                    )
            self.assertEqual(removed, [412])

    def test_attempt_lock_timeout_fails_closed_and_run2_cleans_retry_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            ai_calls: list[int] = []
            removed: list[int] = []
            pr_run2 = _make_pr(413, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments_run2 = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
            with mock.patch.object(gate, "managed_repo_lock", side_effect=TimeoutError("lock busy")):
                self.assertFalse(gate._try_reserve_attempt(state_path, "oahcom/AiMemoryBrainArchitecture", 413, 2, SHA_B))
                act = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture", pr_run2,
                    comments=comments_run2, trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
                    remove_retry_label_fn=lambda _r, n: removed.append(n),
                )
            self.assertEqual(act.action, "attempt_already_recorded")
            self.assertEqual(ai_calls, [])
            self.assertEqual(removed, [413])

    def test_owner_gate_scan_stops_immediately_when_stop_requested(self) -> None:
        stop = {"flag": False}
        reviewed: list[int] = []
        comment_fetches: list[int] = []
        prs = [_make_pr(501, head_sha=SHA_A), _make_pr(502, head_sha=SHA_B), _make_pr(503, head_sha=SHA_C)]

        def _review_timeout_then_stop(_repo: str, pr: dict[str, Any], **_kw: Any) -> gate.OwnerReviewOutcome:
            reviewed.append(int(pr["number"]))
            stop["flag"] = True
            raise subprocess.TimeoutExpired(["chatgpt_eval_dispatch.py"], 900)

        with tempfile.TemporaryDirectory() as td:
            actions = gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-13",
                trusted_logins=["oahcom"],
                attempt_state_path=Path(td) / "attempts.json",
                list_prs_fn=lambda _r, _b: prs,
                get_comments_fn=lambda _r, n: (comment_fetches.append(n), [])[1],
                run_owner_review_fn=_review_timeout_then_stop,
                stop_requested_fn=lambda: stop["flag"],
            )
        self.assertEqual(reviewed, [501])
        self.assertEqual(comment_fetches, [501])
        self.assertEqual([a.pr_number for a in actions], [501])
        self.assertEqual(actions[0].action, "error")

        # Pre-set stop flag skips listing PRs altogether.
        listed: list[int] = []
        actions2 = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            trusted_logins=["oahcom"],
            list_prs_fn=lambda _r, _b: (listed.append(1), prs)[1],
            stop_requested_fn=lambda: True,
        )
        self.assertEqual(actions2, [])
        self.assertEqual(listed, [])

    def test_interruptible_subprocess_terminates_quickly_on_stop_requested(self) -> None:
        import threading, time
        from scripts.ci._release_train_turbo_helpers import run_interruptible_subprocess

        # 1) dispatch_preflight_prompts aborts a long-running child promptly when stop_requested_fn flips.
        stop = {"flag": False}
        timer = threading.Timer(0.25, lambda: stop.__setitem__("flag", True))
        timer.start()
        t0 = time.monotonic()
        try:
            plan = {"base_sha": BASE_SHA, "head_sha": SHA_A, "chief_owner": "A", "prompts": {"owner_A": {"owner": "A", "prompt": "hi"}}}
            with self.assertRaises(InterruptedError):
                pr_preflight_cli.dispatch_preflight_prompts(
                    plan,
                    eval_cmd=f"{sys.executable} -c 'import time; time.sleep(60)'",
                    timeout_seconds=900,
                    stop_requested_fn=lambda: stop["flag"],
                )
        finally:
            timer.cancel()
        self.assertLess(time.monotonic() - t0, 5.0)

        # 2) Child ignoring SIGTERM is escalated to SIGKILL within grace_seconds.
        stop2 = {"flag": False}
        timer2 = threading.Timer(0.2, lambda: stop2.__setitem__("flag", True))
        timer2.start()
        t1 = time.monotonic()
        try:
            with self.assertRaises(InterruptedError):
                run_interruptible_subprocess(
                    [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
                    timeout_seconds=900,
                    stop_requested_fn=lambda: stop2["flag"],
                    poll_interval=0.1,
                    grace_seconds=0.2,
                )
        finally:
            timer2.cancel()
        self.assertLess(time.monotonic() - t1, 3.0)

    def test_turbo_supervisor_decouples_owner_gate_and_enforces_7200s_default_timeout(self) -> None:
        import threading, time
        from scripts.ci import release_train_turbo as turbo

        # 1) AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS defaults to 7200s, rejects <=0/invalid, accepts positive int.
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({}), 7200)
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "0"}), 7200)
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "-5"}), 7200)
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "bad"}), 7200)
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "3600"}), 3600)
        captured_timeouts: list[Any] = []
        plan = {"base_sha": BASE_SHA, "head_sha": SHA_A, "chief_owner": "A", "prompts": {"owner_A": {"owner": "A", "prompt": "p"}}}
        with mock.patch("subprocess.run", side_effect=lambda *a, **kw: (captured_timeouts.append(kw.get("timeout")), subprocess.CompletedProcess(a[0], 0, "", ""))[1]):
            pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd="echo ok", timeout_seconds=0)
        self.assertEqual(captured_timeouts, [7200])

        # 2) TurboSupervisor runs release_train.py immediately even while owner_gate_bg_fn blocks in background,
        #    never spawns duplicate background workers, and stops cleanly on request_stop().
        bg_started = threading.Event()
        bg_release = threading.Event()
        bg_calls: list[str] = []
        train_cycles: list[str] = []

        def _slow_owner_gate(cst_date: str) -> None:
            bg_calls.append(cst_date)
            bg_started.set()
            bg_release.wait(timeout=5.0)

        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=["echo", "ok"],
            pre_cycle_hooks_fn=lambda _d: {"main_sync_blocked": False},
            owner_gate_bg_fn=_slow_owner_gate,
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                cst_date=d, main_sha=MAIN_SHA, today_branch=f"release/{d}", today_branch_sha=SHA_A, eligible_prs=(101,),
            ),
            run_cycle_fn=lambda _cmd, d: (train_cycles.append(d), (0, '{"status":"idle"}', ""))[1],
            sleep_fn=lambda _s: None,
        )
        t0 = time.monotonic()
        try:
            sup.run_once()
            self.assertTrue(bg_started.wait(timeout=2.0))
            self.assertEqual(len(train_cycles), 1)
            self.assertLess(time.monotonic() - t0, 2.0)
            # Second cycle must NOT spawn a duplicate concurrent owner_gate worker while first is active.
            sup._last_idle_identity = None
            sup.run_once()
            self.assertEqual(len(train_cycles), 2)
            self.assertEqual(len(bg_calls), 1)
        finally:
            bg_release.set()
            sup.request_stop()
            if sup._owner_gate_thread is not None:
                sup._owner_gate_thread.join(timeout=2.0)


    def test_interrupted_run1_and_run2_release_attempt_and_preserve_retry_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            pr = _make_pr(number=910, head_sha=SHA_A)
            # (a) Run 1 interrupted -> reservation rolled back -> restart runs Run 1 cleanly.
            run1_calls = 0

            def _run1_flaky(*_a: Any, **_kw: Any) -> gate.OwnerReviewOutcome:
                nonlocal run1_calls
                run1_calls += 1
                if run1_calls == 1:
                    raise InterruptedError("sigterm during run 1")
                return gate.OwnerReviewOutcome(status="changes_requested", summary="fix needed")

            posted: list[str] = []
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=gate.DEFAULT_TRUSTED_LOGINS,
                attempt_state_path=state_path, run_owner_review_fn=_run1_flaky,
                post_comment_fn=lambda _r, _n, b: posted.append(b), rerun_pr_gate_fn=lambda *_a, **_kw: 0,
            )
            self.assertEqual(act1.action, "stopped")
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8")), {})
            act1_retry = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr, comments=[], trusted_logins=gate.DEFAULT_TRUSTED_LOGINS,
                attempt_state_path=state_path, run_owner_review_fn=_run1_flaky,
                post_comment_fn=lambda _r, _n, b: posted.append(b), rerun_pr_gate_fn=lambda *_a, **_kw: 0,
            )
            self.assertEqual(act1_retry.action, "reviewed_run1")
            self.assertEqual(run1_calls, 2)

            # (b) Run 2 interrupted -> run=2 reservation rolled back & owner-review-retry label NOT removed.
            pr_retry = _make_pr(number=910, head_sha=SHA_B, labels=[gate.RETRY_LABEL])
            comments_after_r1 = [{"author": {"login": "oahcom"}, "createdAt": "2026-12-13T00:00:00Z", "body": posted[0]}]
            removed_labels: list[int] = []
            run2_calls = 0

            def _run2_flaky(*_a: Any, **_kw: Any) -> gate.OwnerReviewOutcome:
                nonlocal run2_calls
                run2_calls += 1
                if run2_calls == 1:
                    raise InterruptedError("sigterm during run 2")
                return gate.OwnerReviewOutcome(status="passed", summary="lgtm")

            act2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr_retry, comments=comments_after_r1,
                trusted_logins=gate.DEFAULT_TRUSTED_LOGINS, attempt_state_path=state_path,
                run_owner_review_fn=_run2_flaky, post_comment_fn=lambda _r, _n, b: posted.append(b),
                rerun_pr_gate_fn=lambda *_a, **_kw: 0, remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act2.action, "stopped")
            self.assertEqual(removed_labels, [])
            saved_after_int = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_after_int.get("oahcom/aimemorybrainarchitecture#910"), [{"head": SHA_A, "run": 1}])

            # Restarting Run 2 succeeds and now removes the retry label.
            act2_retry = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr_retry, comments=comments_after_r1,
                trusted_logins=gate.DEFAULT_TRUSTED_LOGINS, attempt_state_path=state_path,
                run_owner_review_fn=_run2_flaky, post_comment_fn=lambda _r, _n, b: posted.append(b),
                rerun_pr_gate_fn=lambda *_a, **_kw: 0, remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act2_retry.action, "reviewed_run2")
            self.assertEqual(removed_labels, [910])

    def test_timeout_validation_bounds_and_preflight_module_alias(self) -> None:
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": True}), 7200)  # type: ignore[dict-item]
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": False}), 7200)  # type: ignore[dict-item]
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": 3600}), 7200)  # type: ignore[dict-item]
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "0"}), 7200)
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "-10"}), 7200)
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "86401"}), 7200)
        self.assertEqual(gate.resolve_owner_gate_dispatch_timeout({"AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS": "86400"}), 86400)

        captured_timeouts: list[Any] = []
        plan = {"base_sha": BASE_SHA, "head_sha": SHA_A, "chief_owner": "A", "prompts": {"owner_A": {"owner": "A", "prompt": "p"}}}
        with mock.patch("subprocess.run", side_effect=lambda *a, **kw: (captured_timeouts.append(kw.get("timeout")), subprocess.CompletedProcess(a[0], 0, "", ""))[1]):
            pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd="echo ok", timeout_seconds=True)  # type: ignore[arg-type]
        self.assertEqual(captured_timeouts, [7200])
        self.assertIs(sys.modules.get("pr_preflight_cli"), sys.modules.get("scripts.ci.pr_preflight_cli"))

    def test_turbo_run_forever_max_cycles_stops_and_kills_bg_subprocess_group(self) -> None:
        import os, threading, time
        from scripts.ci import _release_train_turbo_helpers as helpers
        from scripts.ci import release_train_turbo as turbo
        child_pid_box: list[int] = []
        bg_interrupted = threading.Event()
        sup_holder: list[turbo.TurboSupervisor] = []
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "child.pid"

            def _bg_with_real_child(_cst_date: str) -> None:
                try:
                    helpers.run_interruptible_subprocess(
                        [sys.executable, "-c", f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(60)"],
                        timeout_seconds=120,
                        stop_requested_fn=lambda: bool(sup_holder and sup_holder[0]._stop_requested),
                        poll_interval=0.05,
                        grace_seconds=0.2,
                    )
                except InterruptedError:
                    if pid_file.exists():
                        child_pid_box.append(int(pid_file.read_text(encoding="utf-8").strip()))
                    bg_interrupted.set()

            def _cycle(_cmd: Any, _d: str) -> tuple[int, str, str]:
                deadline = time.monotonic() + 5.0
                while not pid_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                return (0, '{"status":"idle"}', "")

            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=["echo", "ok"],
                pre_cycle_hooks_fn=lambda _d: {"main_sync_blocked": False},
                owner_gate_bg_fn=_bg_with_real_child,
                health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
                fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                    cst_date=d, main_sha=MAIN_SHA, today_branch=f"release/{d}", today_branch_sha=SHA_A, eligible_prs=(101,),
                ),
                run_cycle_fn=_cycle,
                sleep_fn=lambda _s: None,
            )
            sup_holder.append(sup)
            rc = sup.run_forever(max_cycles=1)
            self.assertEqual(rc, 0)
            self.assertTrue(sup._stop_requested)
            self.assertIsNotNone(sup._owner_gate_thread)
            self.assertFalse(sup._owner_gate_thread.is_alive())
            self.assertTrue(bg_interrupted.is_set())
            self.assertEqual(len(child_pid_box), 1)
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid_box[0], 0)

    def test_default_run_owner_review_and_preflight_fallback_produce_nonzero_diff_bytes(self) -> None:
        import contextlib as _contextlib
        import io as _io
        import shutil as _shutil
        repo_prompts = Path(__file__).resolve().parents[2] / "14-ai-development" / "prompts"
        with tempfile.TemporaryDirectory(prefix="aimba-owner-diff-") as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
            subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Owner Gate Test"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.email", "owner-gate@example.invalid"], cwd=work, check=True)
            _shutil.copytree(repo_prompts, work / "14-ai-development" / "prompts")
            target = work / "scripts" / "ci" / "sample_gate_target.py"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("VALUE = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=work, check=True, capture_output=True)
            base_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=work, text=True, capture_output=True, check=True).stdout.strip()
            subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=work, check=True)
            subprocess.run(["git", "push", "origin", "main"], cwd=work, check=True, capture_output=True)
            subprocess.run(["git", "checkout", "-b", "pr-branch"], cwd=work, check=True, capture_output=True)
            target.write_text("VALUE = 2\nEXTRA = 'real-change'\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-m", "feat: real change"], cwd=work, check=True, capture_output=True)
            head_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=work, text=True, capture_output=True, check=True).stdout.strip()
            subprocess.run(["git", "push", "origin", f"{head_sha}:refs/pull/401/head"], cwd=work, check=True, capture_output=True)

            captured_plans: list[dict[str, Any]] = []

            def _fake_dispatch(plan: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                captured_plans.append(plan)
                return {
                    k: {"returncode": 0, "validation_ok": True, "verdict": "APPROVE", "summary": "ok"}
                    for k in plan.get("prompts", {})
                }

            def _parse_scope_metrics(stderr_text: str) -> list[dict[str, Any]]:
                prefix = "[release-train] domain prompt scope: "
                out: list[dict[str, Any]] = []
                for line in stderr_text.splitlines():
                    if prefix in line:
                        out.append(json.loads(line.split(prefix, 1)[1]))
                return out

            pr = {**_make_pr(401, head_sha=head_sha), "baseRefOid": base_sha}
            err_gate = _io.StringIO()
            with mock.patch.object(gate, "_gh_api_paginate_list", return_value=[{"filename": "scripts/ci/sample_gate_target.py"}]), \
                 mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts", side_effect=_fake_dispatch), \
                 _contextlib.redirect_stderr(err_gate):
                outcome = gate._default_run_owner_review(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr,
                    eval_cmd="echo ok",
                    repo_root=work,
                    session_db=root / "nonexistent.db",
                )
            self.assertEqual(outcome.status, "passed")
            self.assertEqual(len(captured_plans), 1)
            prompts = captured_plans[0].get("prompts") or {}
            self.assertTrue(prompts)
            gate_metrics = _parse_scope_metrics(err_gate.getvalue())
            self.assertEqual(len(gate_metrics), len(prompts))
            for m in gate_metrics:
                self.assertGreater(int(m["raw_diff_bytes"]), 0)
                self.assertGreater(int(m["scoped_diff_bytes"]), 0)

            # Direct build_preflight_plan with empty diff_summary also auto-computes _git_diff_stat fallback.
            err_direct = _io.StringIO()
            with _contextlib.redirect_stderr(err_direct):
                direct_plan = pr_preflight_cli.build_preflight_plan(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    repo_root=work,
                    pr_number=401,
                    base_sha=base_sha,
                    head_sha=head_sha,
                    changed_files=["scripts/ci/sample_gate_target.py"],
                    diff_summary="",
                    layer="2",
                )
            self.assertTrue(direct_plan.get("prompts"))
            direct_metrics = _parse_scope_metrics(err_direct.getvalue())
            self.assertEqual(len(direct_metrics), len(direct_plan["prompts"]))
            for m in direct_metrics:
                self.assertGreater(int(m["raw_diff_bytes"]), 0)
                self.assertGreater(int(m["scoped_diff_bytes"]), 0)


if __name__ == "__main__":
    unittest.main()
