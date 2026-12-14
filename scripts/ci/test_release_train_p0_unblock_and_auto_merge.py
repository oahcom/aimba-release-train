#!/usr/bin/env python3
"""Unit tests for Tier -1 retroactive-attestation priority and Fail-Closed auto-squash-merge."""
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

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci import _release_train_pr_owner_gate_gh as gate_gh
from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci.release_train_selection import REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID

REPO = "oahcom/AiMemoryBrainArchitecture"
BRANCH = "release/2026-12-14"
BASE_SHA = "1" * 40
HEAD_SHA = "a" * 40
OTHER_SHA = "b" * 40
ATTESTED_SHA_1 = "c" * 40
ATTESTED_SHA_2 = "d" * 40
TRUSTED = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})


def _attestation_block(commits: list[str], *, version: Any = 1, reason: str | None = "retroactive audit") -> str:
    payload: dict[str, Any] = {"version": version, "attested_commits": commits}
    if reason is not None:
        payload["reason"] = reason
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _valid_review_evidence_comment(head_sha: str = HEAD_SHA) -> dict[str, Any]:
    payload = {
        "head_sha": head_sha,
        "verdict": "APPROVE_2X",
        "worker_session": "ses_worker_001",
        "reviewer_1": "ses_rev1_002",
        "reviewer_2": "ses_rev2_003",
        "review_provider": "chatgpt",
    }
    return {
        "author": {"login": "oahcom"},
        "createdAt": "2026-12-14T01:00:00Z",
        "body": f"Review complete\n<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(payload)} -->",
    }


def _valid_owner_gate_receipt_comment(
    head_sha: str = HEAD_SHA,
    *,
    run: int = 1,
    status: str = "passed",
    author: str = "oahcom",
) -> dict[str, Any]:
    return {
        "author": {"login": author},
        "createdAt": "2026-12-14T01:05:00Z",
        "body": f"{gate.format_owner_gate_receipt(run, head_sha, status)}\n### AIMBA Owner Gate",
    }


def _green_check_runs(
    required: tuple[str, ...] = REQUIRED_CHECKS,
    *,
    app_id: int = REQUIRED_CHECKS_APP_ID,
) -> list[dict[str, Any]]:
    return [
        {
            "id": 100 + idx,
            "name": name,
            "status": "completed",
            "conclusion": "success",
            "created_at": "2026-12-14T01:02:00Z",
            "app": {"id": app_id},
        }
        for idx, name in enumerate(required)
    ]


def _make_pr(
    number: int = 3001,
    *,
    title: str = "fix(core): unblock release train",
    body: str = "Standard PR description.",
    base_ref: str = BRANCH,
    head_sha: str = HEAD_SHA,
    is_draft: bool = False,
    labels: list[str] | None = None,
    mergeable: Any = "MERGEABLE",
    merge_state: str = "CLEAN",
) -> dict[str, Any]:
    return {
        "number": number,
        "title": title,
        "body": body,
        "baseRefName": base_ref,
        "baseRefOid": BASE_SHA,
        "headRefName": f"feat/pr-{number}",
        "headRefOid": head_sha,
        "isDraft": is_draft,
        "isCrossRepository": False,
        "author": {"login": "oahcom"},
        "labels": [{"name": lb} for lb in (labels or [])],
        "mergeable": mergeable,
        "mergeable_state": merge_state,
        "mergeStateStatus": merge_state,
    }


class TestBodyPreservationAndTierPriority(unittest.TestCase):
    def test_graphql_query_and_normalizers_preserve_body(self) -> None:
        self.assertIn("\n        body\n", gate_gh._OPEN_PRS_GRAPHQL_QUERY)
        att = _attestation_block([ATTESTED_SHA_1])
        gql_pr = gate_gh._normalize_graphql_pr(
            {
                "number": 101,
                "title": "t",
                "body": f"Intro\n{att}",
                "baseRefName": BRANCH,
                "baseRefOid": BASE_SHA,
                "headRefName": "feat/x",
                "headRefOid": HEAD_SHA,
                "isDraft": False,
                "isCrossRepository": False,
                "mergeable": "MERGEABLE",
                "mergeStateStatus": "CLEAN",
                "author": {"login": "oahcom"},
                "labels": {"nodes": [{"name": "ready-for-release"}]},
            }
        )
        self.assertEqual(gql_pr["body"], f"Intro\n{att}")
        self.assertEqual(gate_gh._normalize_graphql_pr({"number": 102, "body": None})["body"], "")

        rest_pr = gate_gh._normalize_rest_pr(
            {
                "number": 103,
                "title": "t2",
                "body": att,
                "base": {"ref": BRANCH, "sha": BASE_SHA},
                "head": {"ref": "feat/y", "sha": HEAD_SHA},
                "draft": False,
                "mergeable": True,
                "mergeable_state": "clean",
                "user": {"login": "oahcom"},
                "labels": [],
            }
        )
        self.assertEqual(rest_pr["body"], att)
        self.assertEqual(gate_gh._normalize_rest_pr({"number": 104, "body": None})["body"], "")

    def test_pr_scan_priority_all_tiers_and_deterministic_tie_break(self) -> None:
        att_body = f"Unblock audit\n\n{_attestation_block([ATTESTED_SHA_1])}"
        pr_t_minus1_high = _make_pr(505, body=att_body)
        pr_t_minus1_low = _make_pr(501, body=att_body)
        pr_t0_high = _make_pr(405, labels=["ready-for-release"])
        pr_t0_low = _make_pr(401, labels=["ready-for-release"])
        pr_t1_high = _make_pr(305)
        pr_t1_low = _make_pr(301)
        pr_t2_conflict = _make_pr(201, body=att_body, mergeable="CONFLICTING", merge_state="DIRTY")
        pr_t2_ejected = _make_pr(202, body=att_body, labels=["release-ejected"])
        pr_t2_ejected_rfr = _make_pr(203, labels=["ready-for-release", "release-ejected"])

        self.assertEqual(gate._pr_scan_priority(pr_t_minus1_low), (-1, 501))
        self.assertEqual(gate._pr_scan_priority(pr_t_minus1_high), (-1, 505))
        self.assertEqual(gate._pr_scan_priority(pr_t0_low), (0, 401))
        self.assertEqual(gate._pr_scan_priority(pr_t1_low), (1, 301))
        self.assertEqual(gate._pr_scan_priority(pr_t2_conflict), (2, 201))
        self.assertEqual(gate._pr_scan_priority(pr_t2_ejected), (2, 202))
        self.assertEqual(gate._pr_scan_priority(pr_t2_ejected_rfr), (2, 203))

        shuffled = [
            pr_t2_ejected,
            pr_t1_high,
            pr_t0_high,
            pr_t_minus1_high,
            pr_t2_conflict,
            pr_t1_low,
            pr_t_minus1_low,
            pr_t0_low,
            pr_t2_ejected_rfr,
        ]
        ordered = [p["number"] for p in sorted(shuffled, key=gate._pr_scan_priority)]
        self.assertEqual(ordered, [501, 505, 401, 405, 301, 305, 201, 202, 203])

    def test_pr_scan_priority_fail_closed_rejects_invalid_attestations_and_drafts(self) -> None:
        bad_bodies = [
            "<!-- aimba-retroactive-attestation: {not-valid-json} -->",
            _attestation_block([ATTESTED_SHA_1], version=2),
            _attestation_block([ATTESTED_SHA_1], version=True),
            _attestation_block([ATTESTED_SHA_1], version="1"),
            _attestation_block(["deadbeef"]),
            _attestation_block([ATTESTED_SHA_1.upper()]),
            _attestation_block([]),
            f"```markdown\n{_attestation_block([ATTESTED_SHA_1])}\n```",
            f"Example: `{_attestation_block([ATTESTED_SHA_1])}`",
            f"{_attestation_block([ATTESTED_SHA_1])}\n<!-- aimba-retroactive-attestation: truncated",
        ]
        for idx, body in enumerate(bad_bodies):
            pr = _make_pr(600 + idx, body=body)
            tier, num = gate._pr_scan_priority(pr)
            self.assertEqual((tier, num), (1, 600 + idx), msg=f"unexpected tier for body={body!r}")

        draft_att = _make_pr(699, body=_attestation_block([ATTESTED_SHA_1]), is_draft=True)
        self.assertNotEqual(gate._pr_scan_priority(draft_att)[0], -1)

    def test_scan_dispatches_tier_minus_1_before_ready_for_release(self) -> None:
        pr_att = _make_pr(810, body=_attestation_block([ATTESTED_SHA_1]))
        pr_rfr = _make_pr(805, labels=["ready-for-release"])
        pr_reg = _make_pr(801)
        pr_ej = _make_pr(800, body=_attestation_block([ATTESTED_SHA_1]), labels=["release-ejected"])
        dispatched: list[int] = []
        gate.scan_release_prs_for_owner_gate(
            REPO,
            active_release_branch=BRANCH,
            trusted_logins=list(TRUSTED),
            max_prs_per_cycle=2,
            list_prs_fn=lambda _r, _b: [pr_ej, pr_reg, pr_rfr, pr_att],
            get_comments_fn=lambda _r, _n: [],
            run_owner_review_fn=lambda _r, pr, **_k: (
                dispatched.append(int(pr["number"])),
                gate.OwnerReviewOutcome("passed", "ok"),
            )[1],
            post_comment_fn=lambda *_a: None,
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
        )
        self.assertEqual(dispatched, [810, 805])


class TestFailClosedAutoSquashMerge(unittest.TestCase):
    def test_env_toggle_parsing(self) -> None:
        self.assertTrue(auto_merge.is_auto_squash_merge_enabled({}, default=True))
        self.assertFalse(auto_merge.is_auto_squash_merge_enabled({}, default=False))
        for val in ("0", "false", "FALSE", "no", "off", "invalid-token"):
            self.assertFalse(auto_merge.is_auto_squash_merge_enabled({auto_merge.AUTO_SQUASH_MERGE_ENV: val}, default=True))
        for val in ("1", "true", "TRUE", "yes", "on"):
            self.assertTrue(auto_merge.is_auto_squash_merge_enabled({auto_merge.AUTO_SQUASH_MERGE_ENV: val}, default=False))

    def test_happy_path_non_admin_squash_merge_and_exact_body_preservation(self) -> None:
        att_body = f"Retroactive unblock PR.\n\n{_attestation_block([ATTESTED_SHA_1, ATTESTED_SHA_2])}\n"
        pr = _make_pr(3100, title="fix(train): retroactive attest", body=att_body)
        comments = [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        captured_cmds: list[list[str]] = []

        def _fake_merge(cmd: Any) -> subprocess.CompletedProcess[str]:
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr="")

        res = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            run_merge_fn=_fake_merge,
        )
        self.assertEqual(res.status, "merged")
        self.assertTrue(res.merged)
        self.assertEqual(len(captured_cmds), 1)
        cmd = captured_cmds[0]
        self.assertNotIn("--admin", cmd)
        self.assertEqual(
            cmd,
            [
                "gh",
                "pr",
                "merge",
                "3100",
                "--repo",
                REPO,
                "--squash",
                "--match-head-commit",
                HEAD_SHA,
                "--subject",
                "fix(train): retroactive attest (#3100)",
                "--body",
                att_body,
            ],
        )

    def test_disabled_by_env_and_dry_run_never_invoke_merge(self) -> None:
        pr = _make_pr(3101)
        comments = [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        res_disabled = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={auto_merge.AUTO_SQUASH_MERGE_ENV: "0"},
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            run_merge_fn=lambda c: merge_calls.append(c),
        )
        self.assertEqual(res_disabled.status, "disabled")
        self.assertFalse(res_disabled.merged)

        res_dry = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            dry_run=True,
            env={},
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            run_merge_fn=lambda c: merge_calls.append(c),
        )
        self.assertEqual(res_dry.status, "dry_run")
        self.assertFalse(res_dry.merged)
        self.assertIn("--match-head-commit", res_dry.command)
        self.assertNotIn("--admin", res_dry.command)
        self.assertEqual(merge_calls, [])

    def test_refuses_every_fail_closed_gate_violation(self) -> None:
        base_comments = [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        cases: list[tuple[str, dict[str, Any], list[dict[str, Any]], str | None, list[dict[str, Any]]]] = [
            ("wrong_base_branch", _make_pr(3201, base_ref="main"), base_comments, BRANCH, _green_check_runs()),
            ("missing_active_branch", _make_pr(3202), base_comments, None, _green_check_runs()),
            ("invalid_active_branch_date", _make_pr(3203, base_ref="release/2026-02-30"), base_comments, "release/2026-02-30", _green_check_runs()),
            ("draft_pr", _make_pr(3204, is_draft=True), base_comments, BRANCH, _green_check_runs()),
            ("release_ejected_label", _make_pr(3205, labels=["release-ejected"]), base_comments, BRANCH, _green_check_runs()),
            ("do_not_merge_label", _make_pr(3206, labels=["do-not-merge"]), base_comments, BRANCH, _green_check_runs()),
            ("not_mergeable", _make_pr(3207, mergeable="CONFLICTING"), base_comments, BRANCH, _green_check_runs()),
            ("mergeable_unknown", _make_pr(3208, mergeable="UNKNOWN"), base_comments, BRANCH, _green_check_runs()),
            ("merge_state_dirty", _make_pr(3209, merge_state="DIRTY"), base_comments, BRANCH, _green_check_runs()),
            ("merge_state_blocked", _make_pr(3210, merge_state="BLOCKED"), base_comments, BRANCH, _green_check_runs()),
            ("invalid_head_sha", _make_pr(3211, head_sha="not-a-sha"), base_comments, BRANCH, _green_check_runs()),
            ("empty_title", _make_pr(3212, title="   "), base_comments, BRANCH, _green_check_runs()),
            ("missing_owner_receipt", _make_pr(3213), [_valid_review_evidence_comment()], BRANCH, _green_check_runs()),
            ("untrusted_owner_receipt", _make_pr(3214), [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment(author="random-user")], BRANCH, _green_check_runs()),
            ("changes_requested_receipt", _make_pr(3215), [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment(status="changes_requested")], BRANCH, _green_check_runs()),
            ("auto_bypassed_receipt", _make_pr(3216), [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment(status="auto_bypassed")], BRANCH, _green_check_runs()),
            ("stale_head_receipt", _make_pr(3217), [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment(head_sha=OTHER_SHA)], BRANCH, _green_check_runs()),
            ("spoofed_check_app_id", _make_pr(3218), base_comments, BRANCH, _green_check_runs(app_id=99999)),
            ("missing_required_check", _make_pr(3219), base_comments, BRANCH, _green_check_runs(REQUIRED_CHECKS[:2])),
            (
                "failed_required_check",
                _make_pr(3220),
                base_comments,
                BRANCH,
                [
                    *_green_check_runs(REQUIRED_CHECKS[:2]),
                    {
                        "id": 999,
                        "name": REQUIRED_CHECKS[2],
                        "status": "completed",
                        "conclusion": "failure",
                        "created_at": "2026-12-14T01:02:00Z",
                        "app": {"id": REQUIRED_CHECKS_APP_ID},
                    },
                ],
            ),
            ("missing_review_evidence", _make_pr(3221), [_valid_owner_gate_receipt_comment()], BRANCH, _green_check_runs()),
            ("wrong_head_review_evidence", _make_pr(3222), [_valid_review_evidence_comment(head_sha=OTHER_SHA), _valid_owner_gate_receipt_comment()], BRANCH, _green_check_runs()),
        ]

        for label, pr, comments, active_br, checks in cases:
            with self.subTest(case=label):
                res = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    pr,
                    comments=comments,
                    active_release_branch=active_br,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    get_check_runs_fn=lambda _r, _sha, c=checks: c,
                    run_merge_fn=lambda cmd: merge_calls.append((label, cmd)),
                )
                self.assertEqual(res.status, "refused", msg=f"{label} returned {res}")
                self.assertFalse(res.merged)
        self.assertEqual(merge_calls, [])

    def test_attestation_abort_on_malformed_body_or_sha_loss(self) -> None:
        comments = [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        # Case 1: Malformed attestation block in PR body
        pr_malformed = _make_pr(3301, body="Header\n<!-- aimba-retroactive-attestation: {bad json} -->")
        err_buf1 = io.StringIO()
        with contextlib.redirect_stderr(err_buf1):
            res1 = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr_malformed,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                run_merge_fn=lambda cmd: merge_calls.append(cmd),
            )
        self.assertEqual(res1.status, "attestation_abort")
        self.assertFalse(res1.merged)
        self.assertIn("[ATTESTATION_ABORT]", err_buf1.getvalue())

        # Case 2: Valid PR body, but body_builder_fn drops one attested SHA before gh pr merge
        pr_valid = _make_pr(3302, body=f"Header\n{_attestation_block([ATTESTED_SHA_1, ATTESTED_SHA_2])}")
        err_buf2 = io.StringIO()
        with contextlib.redirect_stderr(err_buf2):
            res2 = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr_valid,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                run_merge_fn=lambda cmd: merge_calls.append(cmd),
                body_builder_fn=lambda _pr, _body: f"Header\n{_attestation_block([ATTESTED_SHA_1])}",
            )
        self.assertEqual(res2.status, "attestation_abort")
        self.assertFalse(res2.merged)
        self.assertIn("[ATTESTATION_ABORT]", err_buf2.getvalue())
        self.assertEqual(merge_calls, [])

        # Case 3: Attestation example inside fenced code block does NOT falsely abort
        pr_docs = _make_pr(3303, body=f"Docs:\n```html\n<!-- aimba-retroactive-attestation: {{bad}} -->\n```")
        res3 = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr_docs,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            dry_run=True,
            env={},
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
        )
        self.assertEqual(res3.status, "dry_run")

    def test_transient_gh_api_and_head_mismatch_errors_handled_cleanly(self) -> None:
        pr = _make_pr(3401)
        comments = [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        with contextlib.redirect_stderr(io.StringIO()):
            res_chk_timeout = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_check_runs_fn=lambda _r, _sha: (_ for _ in ()).throw(TimeoutError("GH API timed out")),
            )
        self.assertEqual(res_chk_timeout.status, "transient_error")
        self.assertFalse(res_chk_timeout.merged)

        with contextlib.redirect_stderr(io.StringIO()):
            res_merge_502 = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                run_merge_fn=lambda cmd: subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="HTTP 502 Bad Gateway"),
            )
        self.assertEqual(res_merge_502.status, "transient_error")
        self.assertFalse(res_merge_502.merged)

        with contextlib.redirect_stderr(io.StringIO()):
            res_sha_mismatch = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                run_merge_fn=lambda cmd: subprocess.CompletedProcess(
                    list(cmd), 1, stdout="", stderr="GraphQL: Head branch was modified. Review and try the merge again."
                ),
            )
        self.assertEqual(res_sha_mismatch.status, "merge_failed")
        self.assertFalse(res_sha_mismatch.merged)


class TestWiringOwnerGateAndTurboHooks(unittest.TestCase):
    def test_scan_wires_auto_merge_for_already_passed_and_isolates_errors(self) -> None:
        pr_merge = _make_pr(3501, body=_attestation_block([ATTESTED_SHA_1]))
        pr_err = _make_pr(3502, labels=["ready-for-release"])
        pr_abort = _make_pr(3503)
        comments = [_valid_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        def _fake_auto_merge(_repo: str, pr: dict[str, Any], **_kw: Any) -> auto_merge.AutoMergeResult:
            num = int(pr["number"])
            if num == 3501:
                return auto_merge.AutoMergeResult(num, HEAD_SHA, status="merged", merged=True, reason="merged")
            if num == 3502:
                raise ConnectionError("transient network drop")
            return auto_merge.AutoMergeResult(num, HEAD_SHA, status="attestation_abort", merged=False, reason="lost sha")

        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                list_prs_fn=lambda _r, _b: [pr_abort, pr_err, pr_merge],
                get_comments_fn=lambda _r, _n: comments,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                auto_squash_merge=True,
                auto_merge_fn=_fake_auto_merge,
            )
        self.assertEqual([(a.pr_number, a.action) for a in actions], [
            (3501, "auto_merged"),
            (3502, "already_passed"),
            (3503, "auto_merge_attestation_abort"),
        ])

    def test_turbo_pre_cycle_hooks_enables_auto_merge_by_default_and_supports_opt_out(self) -> None:
        seen_enabled: list[bool] = []

        def _fake_gate(
            *,
            repo: str,
            active_release_branch: str,
            eval_cmd: str,
            repo_root: Path,
            auto_squash_merge: bool | None = None,
        ) -> list[Any]:
            seen_enabled.append(bool(auto_squash_merge))
            return []

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(auto_merge.AUTO_SQUASH_MERGE_ENV, None)
                turbo_helpers.run_pre_cycle_governance_hooks(
                    repo=REPO,
                    cst_date="2026-12-14",
                    repo_dir=td,
                    run_main_sync=False,
                    owner_gate_fn=_fake_gate,
                )
            with mock.patch.dict(os.environ, {auto_merge.AUTO_SQUASH_MERGE_ENV: "false"}, clear=False):
                turbo_helpers.run_pre_cycle_governance_hooks(
                    repo=REPO,
                    cst_date="2026-12-14",
                    repo_dir=td,
                    run_main_sync=False,
                    owner_gate_fn=_fake_gate,
                )
        self.assertEqual(seen_enabled, [True, False])


if __name__ == "__main__":
    unittest.main()
