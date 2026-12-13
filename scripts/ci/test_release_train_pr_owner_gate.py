#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_pr_owner_gate.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import release_train_turbo as turbo

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
BASE_SHA = "1" * 40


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


def _comment(body: str, *, login: str = "oahcom", assoc: str = "OWNER") -> dict[str, Any]:
    return {"body": body, "author": {"login": login}, "authorAssociation": assoc, "createdAt": "2026-12-13T10:00:00Z"}


class TestOwnerGateEligibilityAndReceipts(unittest.TestCase):
    def test_eligibility_filters_draft_non_release_and_same_repo_sync(self) -> None:
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(), active_release_branch="release/2026-12-13"))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(is_draft=True)))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="main")))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="hotfix/2026-12-13")))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13")))
        # Fork PRs cannot spoof sync/main-to-release-* exemption.
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13", is_cross_repo=True)))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="release/2026-12-12"), active_release_branch="release/2026-12-13"))

    def test_receipt_parsing_ignores_untrusted_authors(self) -> None:
        trusted = gate._resolve_trusted_logins(["oahcom"])
        r1 = gate.format_owner_gate_receipt(1, SHA_A, "passed")
        r2 = gate.format_owner_gate_receipt(2, SHA_B, "auto_bypassed")
        comments = [
            _comment(r1, login="random-stranger", assoc="NONE"),
            _comment(r2, login="oahcom", assoc="OWNER"),
        ]
        parsed = gate.parse_trusted_receipts(comments, trusted_logins=trusted)
        self.assertEqual(len(parsed), 1)
        self.assertEqual((parsed[0].run, parsed[0].head, parsed[0].status), (2, SHA_B, "auto_bypassed"))


class TestOwnerGateStateMachine(unittest.TestCase):
    def test_run1_auto_triggers_passed_and_reruns_pr_gate(self) -> None:
        posted: list[tuple[int, str]] = []
        reruns: list[str] = []
        ai_calls: list[int] = []

        def _review(_repo: str, pr: dict[str, Any], **_kw: Any) -> gate.OwnerReviewOutcome:
            ai_calls.append(int(pr["number"]))
            return gate.OwnerReviewOutcome(status="passed", summary="All Owners approved")

        act = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(101, head_sha=SHA_A),
            comments=[],
            trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=_review,
            post_comment_fn=lambda _r, n, b: posted.append((n, b)),
            rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
            remove_retry_label_fn=lambda _r, _n: None,
        )
        self.assertEqual(act.action, "reviewed_run1")
        self.assertEqual(act.status, "passed")
        self.assertEqual(ai_calls, [101])
        self.assertEqual(reruns, [SHA_A])
        self.assertIn(gate.format_owner_gate_receipt(1, SHA_A, "passed"), posted[0][1])

    def test_run1_changes_requested_never_auto_reruns_on_synchronize_push(self) -> None:
        ai_calls: list[int] = []
        posted: list[str] = []
        comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
        # Head moved to SHA_B (ordinary synchronize push), no /owner-review or label.
        act = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(102, head_sha=SHA_B),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda _r, _h: 0,
            remove_retry_label_fn=lambda _r, _n: None,
        )
        self.assertEqual(act.action, "awaiting_explicit_retry")
        self.assertEqual(ai_calls, [])
        self.assertEqual(posted, [])

    def test_run2_triggers_on_explicit_comment_or_label(self) -> None:
        for trigger_kind in ("comment", "label"):
            with self.subTest(trigger_kind=trigger_kind):
                posted: list[str] = []
                reruns: list[str] = []
                removed_labels: list[int] = []
                comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested"))]
                labels: list[str] = []
                if trigger_kind == "comment":
                    comments.append(_comment("/owner-review please recheck", login="dev-user", assoc="NONE"))
                else:
                    labels.append(gate.RETRY_LABEL)
                act = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    _make_pr(103, head_sha=SHA_B, author="dev-user", labels=labels),
                    comments=comments,
                    trusted_logins=frozenset({"oahcom"}),
                    run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "LGTM"),
                    post_comment_fn=lambda _r, _n, b: posted.append(b),
                    rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
                    remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                )
                self.assertEqual(act.action, "reviewed_run2")
                self.assertEqual(act.run_number, 2)
                self.assertEqual(reruns, [SHA_B])
                self.assertEqual(removed_labels, [103])
                self.assertIn(gate.format_owner_gate_receipt(2, SHA_B, "passed"), posted[0])

    def test_cap_reached_zero_ai_calls_and_idempotent_auto_bypass(self) -> None:
        ai_calls: list[int] = []
        posted: list[str] = []
        reruns: list[str] = []
        comments = [
            _comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested")),
            _comment(gate.format_owner_gate_receipt(2, SHA_B, "changes_requested")),
        ]
        # New head SHA_C after Run 2 changes_requested -> auto_bypassed with 0 AI calls.
        act = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(104, head_sha=SHA_C),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
            remove_retry_label_fn=lambda _r, _n: None,
        )
        self.assertEqual(act.action, "auto_bypassed")
        self.assertEqual(ai_calls, [])
        self.assertEqual(reruns, [SHA_C])
        self.assertIn(gate.format_owner_gate_receipt(2, SHA_C, "auto_bypassed"), posted[0])

        # Re-scanning the same head SHA_C is idempotent (no duplicate comment, 0 AI calls).
        comments.append(_comment(posted[0]))
        act2 = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(104, head_sha=SHA_C),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
            remove_retry_label_fn=lambda _r, _n: None,
        )
        self.assertEqual(act2.action, "already_bypassed")
        self.assertEqual(len(posted), 1)
        self.assertEqual(ai_calls, [])

    def test_eval_error_safe_fails_without_fake_receipt_or_blocking_other_prs(self) -> None:
        posted: list[tuple[int, str]] = []

        def _review(_repo: str, pr: dict[str, Any], **_kw: Any) -> gate.OwnerReviewOutcome:
            if pr["number"] == 201:
                raise RuntimeError("eval_cmd unavailable")
            return gate.OwnerReviewOutcome("passed", "ok")

        actions = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            list_prs_fn=lambda _r, _b: [_make_pr(201, head_sha=SHA_A), _make_pr(202, head_sha=SHA_B)],
            get_comments_fn=lambda _r, _n: [],
            run_owner_review_fn=_review,
            post_comment_fn=lambda _r, n, b: posted.append((n, b)),
            rerun_pr_gate_fn=lambda _r, _h: 0,
            remove_retry_label_fn=lambda _r, _n: None,
        )
        self.assertEqual([a.action for a in actions], ["error", "reviewed_run1"])
        self.assertEqual([n for n, _ in posted], [202])

    def test_turbo_pre_cycle_hooks_order_and_fault_isolation(self) -> None:
        order: list[str] = []

        def _boom_sync(**_kw: Any) -> Any:
            order.append("main_sync")
            raise RuntimeError("sync boom")

        def _ok_gate(**_kw: Any) -> list[gate.PRGateAction]:
            order.append("owner_gate")
            return [gate.PRGateAction(pr_number=1, head_sha=SHA_A, action="reviewed_run1")]

        res = turbo_helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture",
            cst_date="2026-12-13",
            main_sync_fn=_boom_sync,
            owner_gate_fn=_ok_gate,
        )
        self.assertEqual(order, ["main_sync", "owner_gate"])
        self.assertEqual(res["main_sync"]["action"], "error")
        self.assertEqual(res["owner_gate"][0]["action"], "reviewed_run1")

        # Verify TurboSupervisor.run_once calls pre_cycle_hooks_fn when has_tx is False.
        hook_dates: list[str] = []
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=["true"],
            lock_file="/tmp/nonexistent-turbo-test.lock",
            fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                cst_date=d, main_sha=SHA_A, today_branch=f"release/{d}", today_branch_sha=SHA_A, eligible_prs=(),
            ),
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            run_cycle_fn=lambda _cmd, _d: (0, '{"status":"idle"}', ""),
            pre_cycle_hooks_fn=lambda d: hook_dates.append(d),
        )
        action, _ = sup.run_once()
        self.assertEqual(action, "wait_idle")
        self.assertEqual(len(hook_dates), 1)


if __name__ == "__main__":
    unittest.main()
