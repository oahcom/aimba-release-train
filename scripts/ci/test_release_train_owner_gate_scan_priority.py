#!/usr/bin/env python3
"""Unit tests for owner-gate scan priority and tail-starvation prevention."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from scripts.ci import _release_train_owner_gate_scan_priority as sp
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci.release_train_selection import BLOCKING_LABELS

REPO = "oahcom/AiMemoryBrainArchitecture"
BRANCH = "release/2026-12-14"
TRUSTED = frozenset({"oahcom0831-design"})
ATTESTED_SHA = "27cfd2cf2da0" + "0" * 28


def _sha(n: int) -> str:
    return f"{n:040x}"


def _attestation_block(shas: list[str]) -> str:
    payload = json.dumps({"version": 1, "attested_commits": shas})
    return f"<!-- aimba-retroactive-attestation: {payload} -->"


def _receipt_comment(run: int, head_sha: str, status: str, *, author: str = "oahcom0831-design") -> dict[str, Any]:
    return {
        "author": {"login": author},
        "body": f"<!-- aimba-owner-gate: run={run}/2 head={head_sha} status={status} -->\n### Owner Gate",
        "createdAt": "2026-12-14T05:00:00Z",
    }


def _make_pr(
    number: int,
    *,
    head_sha: str | None = None,
    labels: list[str] | None = None,
    body: str = "",
    is_draft: bool = False,
    mergeable: Any = "MERGEABLE",
    merge_state: str = "CLEAN",
    recent_comments: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    pr: dict[str, Any] = {
        "number": number,
        "title": f"PR #{number}",
        "body": body,
        "state": "OPEN",
        "createdAt": "2026-12-14T01:00:00Z",
        "baseRefName": BRANCH,
        "baseRefOid": "b" * 40,
        "headRefName": f"feat/pr-{number}",
        "headRefOid": head_sha or _sha(number),
        "isDraft": is_draft,
        "isCrossRepository": False,
        "author": {"login": "oahcom0831-design"},
        "labels": [{"name": lb} for lb in (labels or [])],
        "mergeable": mergeable,
        "mergeable_state": merge_state,
        "mergeStateStatus": merge_state,
    }
    if recent_comments is not None:
        pr["recentComments"] = recent_comments
    return pr


class TestOwnerGateScanPriority(unittest.TestCase):
    def test_tail_starvation_prevented_via_attempt_state_under_cap_20(self) -> None:
        """25 low-numbered run=0/2 PRs (mix of unlabelled & ready-for-release) must not starve tail #4187."""
        tail_head = _sha(4187)
        prs = [
            _make_pr(3900 + i, labels=["ready-for-release"] if i < 18 else [])
            for i in range(25)
        ]
        prs.append(_make_pr(4187, head_sha=tail_head, labels=["ready-for-release"]))

        with tempfile.TemporaryDirectory() as td:
            attempt_path = Path(td) / "pr_owner_gate_attempts.json"
            attempt_path.write_text(
                json.dumps({f"{REPO.lower()}#4187": [{"run": 1, "head": tail_head}]}),
                encoding="utf-8",
            )
            dispatched: list[int] = []

            def _get_comments(_repo: str, num: int) -> list[dict[str, Any]]:
                if num == 4187:
                    return [_receipt_comment(1, tail_head, "passed")]
                return []

            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                attempt_state_path=attempt_path,
                max_prs_per_cycle=20,
                max_concurrent_prs=1,
                list_prs_fn=lambda _r, _b: list(prs),
                get_comments_fn=_get_comments,
                run_owner_review_fn=lambda _r, pr, **_k: (
                    dispatched.append(int(pr["number"])),
                    gate.OwnerReviewOutcome("passed", "ok"),
                )[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
            )

        self.assertEqual(actions[0].pr_number, 4187)
        self.assertEqual(actions[0].action, "already_passed")
        self.assertEqual(actions[0].run_number, 1)
        self.assertEqual(len(dispatched), 20)
        # First 18 dispatches are ready-for-release run=0/2 PRs in ascending order,
        # followed by the first 2 unlabelled PRs (#3918, #3919).
        self.assertEqual(dispatched[:18], list(range(3900, 3918)))
        self.assertEqual(dispatched[18:], [3918, 3919])

    def test_tail_starvation_prevented_via_embedded_trusted_receipt_without_attempt_state(self) -> None:
        """Even with attempt_state_path=None, embedded trusted run=1/2 passed receipt promotes #4187."""
        tail_head = _sha(4187)
        prs = [_make_pr(3900 + i, labels=["ready-for-release"]) for i in range(26)]
        prs.append(
            _make_pr(
                4187,
                head_sha=tail_head,
                labels=["ready-for-release"],
                recent_comments=[_receipt_comment(1, tail_head, "passed")],
            )
        )
        dispatched: list[int] = []

        def _get_comments(_repo: str, num: int) -> list[dict[str, Any]]:
            return [_receipt_comment(1, tail_head, "passed")] if num == 4187 else []

        actions = gate.scan_release_prs_for_owner_gate(
            REPO,
            active_release_branch=BRANCH,
            trusted_logins=list(TRUSTED),
            attempt_state_path=None,
            max_prs_per_cycle=20,
            max_concurrent_prs=1,
            list_prs_fn=lambda _r, _b: list(prs),
            get_comments_fn=_get_comments,
            run_owner_review_fn=lambda _r, pr, **_k: (
                dispatched.append(int(pr["number"])),
                gate.OwnerReviewOutcome("passed", "ok"),
            )[1],
            post_comment_fn=lambda *_a: None,
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
        )

        self.assertEqual(actions[0].pr_number, 4187)
        self.assertEqual(actions[0].action, "already_passed")
        self.assertEqual(len(dispatched), 20)
        self.assertEqual(dispatched, list(range(3900, 3920)))

    def test_tail_starvation_run2_retry_dispatched_first_under_cap_20(self) -> None:
        """A tail PR with attempt_state run=1 + owner-review-retry is dispatched as run=2/2 before 25 run=0/2 PRs."""
        tail_head = _sha(4187)
        prs = [_make_pr(3900 + i, labels=["ready-for-release"]) for i in range(25)]
        prs.append(_make_pr(4187, head_sha=tail_head, labels=["ready-for-release", "owner-review-retry"]))

        with tempfile.TemporaryDirectory() as td:
            attempt_path = Path(td) / "pr_owner_gate_attempts.json"
            attempt_path.write_text(
                json.dumps({f"{REPO.lower()}#4187": [{"run": 1, "head": tail_head}]}),
                encoding="utf-8",
            )
            dispatched: list[int] = []

            def _get_comments(_repo: str, num: int) -> list[dict[str, Any]]:
                if num == 4187:
                    return [_receipt_comment(1, tail_head, "changes_requested")]
                return []

            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                attempt_state_path=attempt_path,
                max_prs_per_cycle=20,
                max_concurrent_prs=1,
                list_prs_fn=lambda _r, _b: list(prs),
                get_comments_fn=_get_comments,
                run_owner_review_fn=lambda _r, pr, **_k: (
                    dispatched.append(int(pr["number"])),
                    gate.OwnerReviewOutcome("passed", "ok"),
                )[1],
                post_comment_fn=lambda *_a: None,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                remove_retry_label_fn=lambda *_a: None,
            )

        self.assertEqual(actions[0].pr_number, 4187)
        self.assertEqual(actions[0].action, "reviewed_run2")
        self.assertEqual(actions[0].run_number, 2)
        self.assertEqual(len(dispatched), 20)
        self.assertEqual(dispatched[0], 4187)

    def test_five_tier_ordering_and_deterministic_tie_break(self) -> None:
        h_r1_lo, h_r1_hi = _sha(4100), _sha(4187)
        pr_r1_hi = _make_pr(4187, head_sha=h_r1_hi, labels=["ready-for-release"])
        pr_r1_lo = _make_pr(4100, head_sha=h_r1_lo, labels=["ready-for-release"])
        pr_att_hi = _make_pr(4050, body=_attestation_block([ATTESTED_SHA]))
        pr_att_lo = _make_pr(4040, body=_attestation_block([ATTESTED_SHA]))
        pr_rfr_hi = _make_pr(3995, labels=["ready-for-release"])
        pr_rfr_lo = _make_pr(3910, labels=["ready-for-release"])
        pr_reg_hi = _make_pr(3850)
        pr_reg_lo = _make_pr(3800)
        pr_blk = _make_pr(3700, head_sha=h_r1_hi, labels=["ready-for-release", "do-not-merge"])
        pr_cfl = _make_pr(3600, head_sha=h_r1_hi, labels=["ready-for-release"], mergeable="CONFLICTING", merge_state="DIRTY")

        attempt_state = {
            f"{REPO.lower()}#4187": [{"run": 1, "head": h_r1_hi}],
            f"{REPO.lower()}#4100": [{"run": 1, "head": h_r1_lo}],
            f"{REPO.lower()}#3700": [{"run": 1, "head": h_r1_hi}],
            f"{REPO.lower()}#3600": [{"run": 1, "head": h_r1_hi}],
        }
        shuffled = [
            pr_reg_hi, pr_cfl, pr_rfr_hi, pr_r1_hi, pr_att_hi,
            pr_blk, pr_reg_lo, pr_rfr_lo, pr_att_lo, pr_r1_lo,
        ]
        ordered = [
            p["number"]
            for p in sorted(
                shuffled,
                key=lambda p: sp.pr_scan_priority_key(
                    p, repo=REPO, trusted_logins=TRUSTED, attempt_state=attempt_state,
                ),
            )
        ]
        self.assertEqual(ordered, [4100, 4187, 4040, 4050, 3910, 3995, 3800, 3850, 3600, 3700])

    def test_fail_closed_demotions_and_non_promotions(self) -> None:
        h = _sha(4200)
        attempt_state = {f"{REPO.lower()}#4200": [{"run": 1, "head": h}]}

        # changes_requested comment overrides attempt_state -> stays tier 0
        pr_cr = _make_pr(
            4200, head_sha=h, labels=["ready-for-release"],
            recent_comments=[_receipt_comment(1, h, "changes_requested")],
        )
        self.assertEqual(
            sp.pr_scan_priority_key(pr_cr, repo=REPO, trusted_logins=TRUSTED, attempt_state=attempt_state),
            (sp.TIER_READY_FOR_RELEASE, 4200),
        )

        # run=2/2 already done -> stays tier 0
        pr_r2 = _make_pr(
            4200, head_sha=h, labels=["ready-for-release"],
            recent_comments=[_receipt_comment(1, h, "passed"), _receipt_comment(2, h, "passed")],
        )
        self.assertEqual(
            sp.pr_scan_priority_key(pr_r2, repo=REPO, trusted_logins=TRUSTED, attempt_state=attempt_state),
            (sp.TIER_READY_FOR_RELEASE, 4200),
        )

        # untrusted login receipt ignored when attempt_state absent -> stays tier 0
        pr_untrusted = _make_pr(
            4201, head_sha=h, labels=["ready-for-release"],
            recent_comments=[_receipt_comment(1, h, "passed", author="random-user")],
        )
        self.assertEqual(
            sp.pr_scan_priority_key(pr_untrusted, repo=REPO, trusted_logins=TRUSTED, attempt_state={}),
            (sp.TIER_READY_FOR_RELEASE, 4201),
        )

        # fenced code block receipt ignored -> stays tier 0
        pr_fenced = _make_pr(
            4202, head_sha=h, labels=["ready-for-release"],
            recent_comments=[{
                "author": {"login": "oahcom0831-design"},
                "body": f"```markdown\n<!-- aimba-owner-gate: run=1/2 head={h} status=passed -->\n```",
            }],
        )
        self.assertEqual(
            sp.pr_scan_priority_key(pr_fenced, repo=REPO, trusted_logins=TRUSTED, attempt_state={}),
            (sp.TIER_READY_FOR_RELEASE, 4202),
        )

        # stale head mismatch in attempt_state -> stays tier 0
        pr_stale = _make_pr(4200, head_sha=_sha(9999), labels=["ready-for-release"])
        self.assertEqual(
            sp.pr_scan_priority_key(pr_stale, repo=REPO, trusted_logins=TRUSTED, attempt_state=attempt_state),
            (sp.TIER_READY_FOR_RELEASE, 4200),
        )

        # draft PR never promoted to tier -2
        pr_draft = _make_pr(4200, head_sha=h, labels=["ready-for-release"], is_draft=True)
        self.assertEqual(
            sp.pr_scan_priority_key(pr_draft, repo=REPO, trusted_logins=TRUSTED, attempt_state=attempt_state),
            (sp.TIER_READY_FOR_RELEASE, 4200),
        )

        # missing ready-for-release label with run=1/2 -> demoted to tier 1
        pr_unlabelled = _make_pr(4200, head_sha=h, labels=[])
        self.assertEqual(
            sp.pr_scan_priority_key(pr_unlabelled, repo=REPO, trusted_logins=TRUSTED, attempt_state=attempt_state),
            (sp.TIER_REGULAR, 4200),
        )

        # every blocking label demotes to tier 2 even with ready-for-release + run=1/2
        for lb in BLOCKING_LABELS:
            pr_b = _make_pr(4200, head_sha=h, labels=["ready-for-release", lb])
            self.assertEqual(
                sp.pr_scan_priority_key(pr_b, repo=REPO, trusted_logins=TRUSTED, attempt_state=attempt_state),
                (sp.TIER_BLOCKED_OR_CONFLICTED, 4200),
            )

    def test_corrupt_attempt_state_fails_open_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "corrupt.json"
            bad.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(sp.load_attempt_state_readonly(bad), {})
            self.assertEqual(sp.load_attempt_state_readonly(Path(td) / "missing.json"), {})


if __name__ == "__main__":
    unittest.main()
