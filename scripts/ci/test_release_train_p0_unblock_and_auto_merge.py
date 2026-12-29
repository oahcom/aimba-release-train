#!/usr/bin/env python3
"""Unit and adversarial tests for Tier -1 priority and Fail-Closed auto-squash-merge."""
from __future__ import annotations

import contextlib
import inspect
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci import _release_train_integration_helpers as integration_helpers
from scripts.ci import owner_gate_state as gate_concurrency
from scripts.ci import owner_gate_state as gate_gh
from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import pr_owner_gate as gate
from scripts.ci._release_train_diff_fingerprint import format_owner_gate_receipt
from scripts.ci.release_train_evidence import sha256_text
from scripts.ci.release_train_selection import BLOCKING_LABELS, READY_LABEL, REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID

REPO = "oahcom/AiMemoryBrainArchitecture"
BRANCH = "release/2026-12-14"
BASE_SHA = "1" * 40
HEAD_SHA = "a" * 40
OTHER_SHA = "b" * 40
ATTESTED_SHA_1 = "c" * 40
ATTESTED_SHA_2 = "d" * 40
POST_CUTOFF_CREATED_AT = "2026-12-14T00:30:00Z"
WORKER_UUID = "11111111-1111-4111-8111-111111111111"
REV1_UUID = "22222222-2222-4222-8222-222222222222"
REV2_UUID = "33333333-3333-4333-8333-333333333333"
TRUSTED = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})


def _ok_session_verifier(_ev: dict[str, str], _sha: str) -> tuple[bool, str]:
    return True, "ok"


def _attestation_block(commits: list[str], *, version: Any = 1, reason: str | None = "retroactive audit") -> str:
    payload: dict[str, Any] = {"version": version, "attested_commits": commits}
    if reason is not None:
        payload["reason"] = reason
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _valid_v2_review_evidence_comment(head_sha: str = HEAD_SHA) -> dict[str, Any]:
    """Real Schema V2 (11 canonical fields + valid UUIDs + strict APPROVE replies)."""
    payload = {
        "schema_version": 2,
        "head_sha": head_sha,
        "verdict": "APPROVE_2X",
        "worker_session": WORKER_UUID,
        "reviewer_1": REV1_UUID,
        "reviewer_2": REV2_UUID,
        "review_provider": "chatgpt",
        "reviewer_1_prompt_sha256": sha256_text(f"Adversarial review #1 for {head_sha}"),
        "reviewer_2_prompt_sha256": sha256_text(f"Adversarial review #2 for {head_sha}"),
        "reviewer_1_reply": "Independent audit 1 passed with zero findings.\nFINAL_VERDICT: APPROVE",
        "reviewer_2_reply": "Independent audit 2 passed with zero findings.\nFINAL_VERDICT: APPROVE",
    }
    return {
        "author": {"login": "oahcom"},
        "createdAt": "2026-12-14T01:00:00Z",
        "body": f"Review complete\n<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(payload)} -->",
    }


def _forged_v1_review_evidence_comment(head_sha: str = HEAD_SHA) -> dict[str, Any]:
    """V1-only minimal evidence that MUST be rejected past Schema V2 cutoff."""
    payload = {
        "head_sha": head_sha,
        "verdict": "APPROVE_2X",
        "worker_session": WORKER_UUID,
        "reviewer_1": REV1_UUID,
        "reviewer_2": REV2_UUID,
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
    created_at: str = "2026-12-14T01:05:00Z",
) -> dict[str, Any]:
    return {
        "author": {"login": author},
        "createdAt": created_at,
        "body": f"{format_owner_gate_receipt(run, head_sha, status)}\n### AIMBA Owner Gate",
    }


def _auto_bypassed_receipt_with_fp(head_sha: str, fp: str, *, run: int = 2) -> dict[str, Any]:
    return {
        "author": {"login": "oahcom"},
        "createdAt": "2026-12-14T01:05:00Z",
        "body": f"{format_owner_gate_receipt(run, head_sha, 'auto_bypassed', diff_fingerprint=fp)}\n### AIMBA Owner Gate",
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
    state: str = "OPEN",
    created_at: str = POST_CUTOFF_CREATED_AT,
    base_ref: str = BRANCH,
    head_sha: str = HEAD_SHA,
    is_draft: bool = False,
    is_cross_repo: bool = False,
    labels: list[str] | None = None,
    mergeable: Any = "MERGEABLE",
    merge_state: str = "CLEAN",
) -> dict[str, Any]:
    return {
        "number": number,
        "title": title,
        "body": body,
        "state": state,
        "createdAt": created_at,
        "baseRefName": base_ref,
        "baseRefOid": BASE_SHA,
        "headRefName": f"feat/pr-{number}",
        "headRefOid": head_sha,
        "isDraft": is_draft,
        "isCrossRepository": is_cross_repo,
        "author": {"login": "oahcom"},
        "labels": [{"name": lb} for lb in (labels or [])],
        "mergeable": mergeable,
        "mergeable_state": merge_state,
        "mergeStateStatus": merge_state,
    }


def _make_ready_pr(
    number: int = 3001,
    *,
    labels: list[str] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Build a merge-eligible PR fixture explicitly carrying `ready-for-release`."""
    eff_labels = [READY_LABEL] if labels is None else list(labels)
    return _make_pr(number, labels=eff_labels, **kwargs)


class TestBodyPreservationAndTierPriority(unittest.TestCase):
    def test_graphql_query_and_normalizers_preserve_body_created_at_state_and_cross_repo(self) -> None:
        self.assertIn("\n        body\n", gate_gh._OPEN_PRS_GRAPHQL_QUERY)
        self.assertIn("\n        createdAt\n", gate_gh._OPEN_PRS_GRAPHQL_QUERY)
        self.assertIn("\n        isCrossRepository\n", gate_gh._OPEN_PRS_GRAPHQL_QUERY)
        att = _attestation_block([ATTESTED_SHA_1])
        gql_pr = gate_gh._normalize_graphql_pr(
            {
                "number": 101,
                "title": "t",
                "body": f"Intro\n{att}",
                "state": "OPEN",
                "createdAt": POST_CUTOFF_CREATED_AT,
                "baseRefName": BRANCH,
                "baseRefOid": BASE_SHA,
                "headRefName": "feat/x",
                "headRefOid": HEAD_SHA,
                "isDraft": False,
                "isCrossRepository": True,
                "mergeable": "MERGEABLE",
                "mergeStateStatus": "CLEAN",
                "author": {"login": "oahcom"},
                "labels": {"nodes": [{"name": "ready-for-release"}]},
            }
        )
        self.assertEqual(gql_pr["body"], f"Intro\n{att}")
        self.assertEqual(gql_pr["createdAt"], POST_CUTOFF_CREATED_AT)
        self.assertEqual(gql_pr["state"], "OPEN")
        self.assertTrue(gql_pr["isCrossRepository"])
        self.assertEqual(gate_gh._normalize_graphql_pr({"number": 102, "body": None})["body"], "")

    def test_scan_dispatches_tier_minus_1_before_ready_for_release(self) -> None:
        import tempfile
        from pathlib import Path
        pr_att = _make_pr(810, body=_attestation_block([ATTESTED_SHA_1]))
        pr_rfr = _make_pr(805, labels=["ready-for-release"])
        pr_reg = _make_pr(801)
        pr_dnm = _make_pr(800, body=_attestation_block([ATTESTED_SHA_1]), labels=["do-not-merge"])
        dispatched: list[int] = []
        with tempfile.TemporaryDirectory() as td:
            gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                max_prs_per_cycle=2,
                attempt_state_path=Path(td) / "attempts.json",
                list_prs_fn=lambda _r, _b: [pr_dnm, pr_reg, pr_rfr, pr_att],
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

    def test_happy_path_uses_body_file_stdin_and_exact_body_preservation(self) -> None:
        # Leading '-' and long body prove --body-file - eliminates ARG_MAX / flag-parsing issues.
        att_body = f"--leading-dash-body\n\n{'x' * 4096}\n{_attestation_block([ATTESTED_SHA_1, ATTESTED_SHA_2])}\n"
        pr = _make_ready_pr(3100, title="fix(train): retroactive attest", body=att_body)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        captured: list[tuple[list[str], str | None]] = []

        def _fake_merge(cmd: Any, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
            captured.append((list(cmd), input_text))
            return subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr="")

        res = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(pr),
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=_fake_merge,
        )
        self.assertEqual(res.status, "merged")
        self.assertTrue(res.merged)
        self.assertEqual(len(captured), 1)
        cmd, stdin_body = captured[0]
        self.assertNotIn("--admin", cmd)
        self.assertNotIn("--body", cmd)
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
                "--body-file",
                "-",
            ],
        )
        self.assertEqual(stdin_body, att_body)

    def test_default_run_merge_forwards_stdin_input_text(self) -> None:
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(["gh"], 0, stdout="", stderr="")
            auto_merge._default_run_merge(["gh", "pr", "merge", "--body-file", "-"], input_text="hello body")
            mock_run.assert_called_once()
            self.assertEqual(mock_run.call_args.kwargs["input"], "hello body")

    def test_missing_or_failing_session_verifier_fails_closed(self) -> None:
        pr = _make_ready_pr(3110)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        err_missing = io.StringIO()
        with contextlib.redirect_stderr(err_missing):
            res_missing = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=None,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        self.assertEqual(res_missing.status, "refused")
        self.assertIn("missing_session_verifier", res_missing.reason)
        self.assertIn("[AUTO_MERGE_REFUSED]", err_missing.getvalue())
        self.assertIn("pr=#3110", err_missing.getvalue())

        with contextlib.redirect_stderr(io.StringIO()):
            res_fail = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=lambda _ev, _sha: (False, "sqlite receipt missing"),
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        self.assertEqual(res_fail.status, "refused")
        self.assertIn("sqlite receipt missing", res_fail.reason)
        self.assertEqual(merge_calls, [])

    def test_v2_cutoff_rejects_missing_created_at_and_v1_forged_evidence(self) -> None:
        merge_calls: list[Any] = []

        # Missing createdAt must Fail-Closed (never silently downgrade to V1)
        pr_no_ts = _make_ready_pr(3120, created_at="")
        v1_comments = [_forged_v1_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        with contextlib.redirect_stderr(io.StringIO()):
            res_no_ts = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr_no_ts,
                comments=v1_comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr_no_ts),
                get_comments_fn=lambda _r, _n: list(v1_comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        self.assertEqual(res_no_ts.status, "refused")
        self.assertIn("createdAt", res_no_ts.reason)

        # Valid createdAt + V1 forged evidence must be rejected by Schema V2 cutoff
        pr_v1_ev = _make_ready_pr(3121, created_at=POST_CUTOFF_CREATED_AT)
        with contextlib.redirect_stderr(io.StringIO()):
            res_v1 = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr_v1_ev,
                comments=v1_comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr_v1_ev),
                get_comments_fn=lambda _r, _n: list(v1_comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        self.assertEqual(res_v1.status, "refused")
        self.assertIn("schema v2", res_v1.reason.lower())
        self.assertEqual(merge_calls, [])

    def test_toctou_live_refresh_blocks_mid_cycle_mutations_and_uses_live_body(self) -> None:
        stale_clean_pr = _make_ready_pr(3130, body="Original clean body")
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        toctou_mutations: list[tuple[str, dict[str, Any], str]] = [
            ("ready_label_removed", _make_pr(3130, labels=[]), "refused"),
            ("do_not_merge_added", _make_ready_pr(3130, labels=[READY_LABEL, "do-not-merge"]), "refused"),
            ("converted_to_draft", _make_ready_pr(3130, is_draft=True), "refused"),
            ("head_sha_drifted", _make_ready_pr(3130, head_sha=OTHER_SHA), "refused"),
            ("pr_closed", _make_ready_pr(3130, state="CLOSED"), "refused"),
            ("pr_already_merged", _make_ready_pr(3130, state="MERGED"), "refused"),
            ("cross_repo_fork", _make_ready_pr(3130, is_cross_repo=True), "refused"),
            (
                "body_tampered_malformed_attestation",
                _make_ready_pr(3130, body="Tampered\n<!-- aimba-retroactive-attestation: {bad} -->"),
                "attestation_abort",
            ),
        ]
        for label, live_pr, expected_status in toctou_mutations:
            with self.subTest(toctou=label), contextlib.redirect_stderr(io.StringIO()):
                res = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    stale_clean_pr,
                    comments=comments,
                    active_release_branch=BRANCH,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_ok_session_verifier,
                    get_pr_fn=lambda _r, _n, lp=live_pr: dict(lp),
                    get_comments_fn=lambda _r, _n: list(comments),
                    get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append((label, cmd)),
                )
                self.assertEqual(res.status, expected_status, msg=f"{label} returned {res}")
                self.assertFalse(res.merged)
        self.assertEqual(merge_calls, [])

        # Live refresh failure is Fail-Closed transient_error
        with contextlib.redirect_stderr(io.StringIO()):
            res_refresh_err = auto_merge.maybe_auto_squash_merge(
                REPO,
                stale_clean_pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: (_ for _ in ()).throw(TimeoutError("gh pr view timed out")),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            )
        self.assertEqual(res_refresh_err.status, "transient_error")

        # Live updated valid body (with attestation) is what gets passed via stdin
        live_updated = _make_ready_pr(3130, body=f"Live updated body\n{_attestation_block([ATTESTED_SHA_1])}")
        seen_stdin: list[str | None] = []
        res_live = auto_merge.maybe_auto_squash_merge(
            REPO,
            stale_clean_pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(live_updated),
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, *, input_text=None: (
                seen_stdin.append(input_text),
                subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr=""),
            )[1],
        )
        self.assertEqual(res_live.status, "merged")
        self.assertEqual(seen_stdin, [live_updated["body"]])

    def test_disabled_by_env_and_dry_run_never_invoke_merge(self) -> None:
        pr = _make_ready_pr(3101)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        res_disabled = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={auto_merge.AUTO_SQUASH_MERGE_ENV: "0"},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(pr),
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda c, **_kw: merge_calls.append(c),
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
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(pr),
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda c, **_kw: merge_calls.append(c),
        )
        self.assertEqual(res_dry.status, "dry_run")
        self.assertFalse(res_dry.merged)
        self.assertIn("--match-head-commit", res_dry.command)
        self.assertIn("--body-file", res_dry.command)
        self.assertNotIn("--admin", res_dry.command)
        self.assertEqual(merge_calls, [])

    def test_refuses_every_fail_closed_gate_violation(self) -> None:
        base_comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        cases: list[tuple[str, dict[str, Any], list[dict[str, Any]], str | None, list[dict[str, Any]]]] = [
            ("missing_ready_for_release_label", _make_pr(3200, labels=[]), base_comments, BRANCH, _green_check_runs()),
            ("wrong_base_branch", _make_ready_pr(3201, base_ref="main"), base_comments, BRANCH, _green_check_runs()),
            ("missing_active_branch", _make_ready_pr(3202), base_comments, None, _green_check_runs()),
            ("invalid_active_branch_date", _make_ready_pr(3203, base_ref="release/2026-02-30"), base_comments, "release/2026-02-30", _green_check_runs()),
            ("draft_pr", _make_ready_pr(3204, is_draft=True), base_comments, BRANCH, _green_check_runs()),
            ("release_ejected_label", _make_ready_pr(3205, labels=[READY_LABEL, "release-ejected"]), base_comments, BRANCH, _green_check_runs()),
            ("do_not_merge_label", _make_ready_pr(3206, labels=[READY_LABEL, "do-not-merge"]), base_comments, BRANCH, _green_check_runs()),
            ("not_mergeable", _make_ready_pr(3207, mergeable="CONFLICTING"), base_comments, BRANCH, _green_check_runs()),
            ("mergeable_unknown", _make_ready_pr(3208, mergeable="UNKNOWN"), base_comments, BRANCH, _green_check_runs()),
            ("merge_state_dirty", _make_ready_pr(3209, merge_state="DIRTY"), base_comments, BRANCH, _green_check_runs()),
            ("merge_state_blocked", _make_ready_pr(3210, merge_state="BLOCKED"), base_comments, BRANCH, _green_check_runs()),
            ("invalid_head_sha", _make_ready_pr(3211, head_sha="not-a-sha"), base_comments, BRANCH, _green_check_runs()),
            ("empty_title", _make_ready_pr(3212, title="   "), base_comments, BRANCH, _green_check_runs()),
            ("missing_owner_receipt", _make_ready_pr(3213), [_valid_v2_review_evidence_comment()], BRANCH, _green_check_runs()),
            ("untrusted_owner_receipt", _make_ready_pr(3214), [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment(author="random-user")], BRANCH, _green_check_runs()),
            ("changes_requested_receipt", _make_ready_pr(3215), [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment(status="changes_requested")], BRANCH, _green_check_runs()),
            ("stale_auto_bypassed_receipt", _make_ready_pr(3216), [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment(head_sha=OTHER_SHA, status="auto_bypassed")], BRANCH, _green_check_runs()),
            ("stale_head_receipt", _make_ready_pr(3217), [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment(head_sha=OTHER_SHA)], BRANCH, _green_check_runs()),
            ("spoofed_check_app_id", _make_ready_pr(3218), base_comments, BRANCH, _green_check_runs(app_id=99999)),
            ("missing_required_check", _make_ready_pr(3219), base_comments, BRANCH, _green_check_runs(REQUIRED_CHECKS[:2])),
            (
                "failed_required_check",
                _make_ready_pr(3220),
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
            ("missing_review_evidence", _make_ready_pr(3221), [_valid_owner_gate_receipt_comment()], BRANCH, _green_check_runs()),
            ("wrong_head_review_evidence", _make_ready_pr(3222), [_valid_v2_review_evidence_comment(head_sha=OTHER_SHA), _valid_owner_gate_receipt_comment()], BRANCH, _green_check_runs()),
            ("cross_repo_pr", _make_ready_pr(3223, is_cross_repo=True), base_comments, BRANCH, _green_check_runs()),
        ]

        for label, pr, comments, active_br, checks in cases:
            with self.subTest(case=label), contextlib.redirect_stderr(io.StringIO()):
                res = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    pr,
                    comments=comments,
                    active_release_branch=active_br,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_ok_session_verifier,
                    get_pr_fn=lambda _r, _n, p=pr: dict(p),
                    get_comments_fn=lambda _r, _n, cm=comments: list(cm),
                    get_check_runs_fn=lambda _r, _sha, c=checks: c,
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append((label, cmd)),
                    sleep_fn=lambda _s: None,
                )
                self.assertEqual(res.status, "refused", msg=f"{label} returned {res}")
                self.assertFalse(res.merged)
        self.assertEqual(merge_calls, [])

    def test_same_head_auto_bypassed_receipt_merges_when_all_gates_pass(self) -> None:
        pr = _make_ready_pr(3230)
        comments = [
            _valid_v2_review_evidence_comment(),
            _valid_owner_gate_receipt_comment(run=2, status="auto_bypassed"),
        ]
        merge_calls: list[Any] = []
        res = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(pr),
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: (
                merge_calls.append(cmd),
                subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr=""),
            )[1],
            sleep_fn=lambda _s: None,
        )
        self.assertEqual(res.status, "merged", msg=res.reason)
        self.assertTrue(res.merged)
        self.assertEqual(len(merge_calls), 1)
        self.assertIn("--match-head-commit", merge_calls[0])
        self.assertIn(HEAD_SHA, merge_calls[0])

    def test_auto_bypassed_receipt_does_not_loosen_other_gates(self) -> None:
        bypassed_comments = [
            _valid_v2_review_evidence_comment(),
            _valid_owner_gate_receipt_comment(run=2, status="auto_bypassed"),
        ]
        cases: list[tuple[str, dict[str, Any], list[dict[str, Any]], str | None, list[dict[str, Any]]]] = [
            ("missing_ready_for_release_label", _make_pr(3231, labels=[]), bypassed_comments, BRANCH, _green_check_runs()),
            ("blocking_label", _make_ready_pr(3232, labels=[READY_LABEL, "do-not-merge"]), bypassed_comments, BRANCH, _green_check_runs()),
            ("draft_pr", _make_ready_pr(3240, is_draft=True), bypassed_comments, BRANCH, _green_check_runs()),
            ("merge_state_dirty", _make_ready_pr(3233, merge_state="DIRTY"), bypassed_comments, BRANCH, _green_check_runs()),
            (
                "failed_required_check",
                _make_ready_pr(3234),
                bypassed_comments,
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
            (
                "missing_review_evidence",
                _make_ready_pr(3235),
                [_valid_owner_gate_receipt_comment(run=2, status="auto_bypassed")],
                BRANCH,
                _green_check_runs(),
            ),
            (
                "stale_auto_bypassed_receipt",
                _make_ready_pr(3236),
                [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment(head_sha=OTHER_SHA, run=2, status="auto_bypassed")],
                BRANCH,
                _green_check_runs(),
            ),
            (
                "stale_auto_bypassed_receipt_with_fp",
                _make_ready_pr(3237),
                [_valid_v2_review_evidence_comment(), _auto_bypassed_receipt_with_fp(OTHER_SHA, "ab" * 32)],
                BRANCH,
                _green_check_runs(),
            ),
            (
                "run1_auto_bypassed_receipt",
                _make_ready_pr(3238),
                [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment(run=1, status="auto_bypassed")],
                BRANCH,
                _green_check_runs(),
            ),
        ]
        merge_calls: list[Any] = []
        for label, pr, comments, active_br, checks in cases:
            with self.subTest(case=label), contextlib.redirect_stderr(io.StringIO()):
                res = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    pr,
                    comments=comments,
                    active_release_branch=active_br,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_ok_session_verifier,
                    get_pr_fn=lambda _r, _n, p=pr: dict(p),
                    get_comments_fn=lambda _r, _n, cm=comments: list(cm),
                    get_check_runs_fn=lambda _r, _sha, c=checks: c,
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append((label, cmd)),
                    sleep_fn=lambda _s: None,
                )
                self.assertEqual(res.status, "refused", msg=f"{label} returned {res}")
                self.assertFalse(res.merged)
        self.assertEqual(merge_calls, [])

    def test_auto_bypassed_receipt_requires_max_owner_gate_runs(self) -> None:
        pr = _make_ready_pr(3239)
        run1_comments = [
            _valid_v2_review_evidence_comment(),
            _valid_owner_gate_receipt_comment(run=1, status="auto_bypassed"),
        ]
        merge_calls: list[Any] = []
        with contextlib.redirect_stderr(io.StringIO()):
            res = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=run1_comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(run1_comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(res.status, "refused", msg=res.reason)
        self.assertFalse(res.merged)
        self.assertIn("run=1/2", res.reason)
        self.assertEqual(merge_calls, [])

        fake_bad_max_runs = SimpleNamespace(
            run=2,
            max_runs=3,
            head=HEAD_SHA,
            status="auto_bypassed",
            created_at="2026-12-14T01:05:00Z",
            author="oahcom",
            comment_index=1,
            fp="",
        )
        with (
            mock.patch.object(auto_merge, "parse_trusted_receipts", return_value=[fake_bad_max_runs]),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            res_max = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=run1_comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(run1_comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(res_max.status, "refused", msg=res_max.reason)
        self.assertFalse(res_max.merged)
        self.assertIn("run=2/3", res_max.reason)
        self.assertEqual(merge_calls, [])

        scan_auto_merge_calls: list[int] = []
        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=lambda _r, _n: list(run1_comments),
                rerun_pr_gate_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("run=1 auto_bypassed must not rerun gate")),
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("no owner review expected")),
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=lambda _r, p, **_k: (scan_auto_merge_calls.append(int(p["number"])), None)[1],
            )
        self.assertEqual([(a.pr_number, a.action, a.run_number) for a in actions], [(3239, "awaiting_explicit_retry", 1)])
        self.assertEqual(scan_auto_merge_calls, [])

    def test_attestation_abort_on_malformed_body_or_sha_loss(self) -> None:
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        pr_malformed = _make_ready_pr(3301, body="Header\n<!-- aimba-retroactive-attestation: {bad json} -->")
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
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr_malformed),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        self.assertEqual(res1.status, "attestation_abort")
        self.assertIn("[ATTESTATION_ABORT]", err_buf1.getvalue())

        pr_valid = _make_ready_pr(3302, body=f"Header\n{_attestation_block([ATTESTED_SHA_1, ATTESTED_SHA_2])}")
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
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr_valid),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                body_builder_fn=lambda _pr, _body: f"Header\n{_attestation_block([ATTESTED_SHA_1])}",
            )
        self.assertEqual(res2.status, "attestation_abort")
        self.assertIn("[ATTESTATION_ABORT]", err_buf2.getvalue())
        self.assertEqual(merge_calls, [])

        pr_docs = _make_ready_pr(3303, body="Docs:\n```html\n<!-- aimba-retroactive-attestation: {bad} -->\n```")
        res3 = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr_docs,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            dry_run=True,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(pr_docs),
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
        )
        self.assertEqual(res3.status, "dry_run")

    def test_timeout_expired_and_transient_errors_handled_cleanly(self) -> None:
        pr = _make_ready_pr(3401)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        with contextlib.redirect_stderr(io.StringIO()):
            res_chk_timeout = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: (_ for _ in ()).throw(TimeoutError("GH API timed out")),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            )
        self.assertEqual(res_chk_timeout.status, "transient_error")

        with contextlib.redirect_stderr(io.StringIO()):
            res_merge_timeout = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(list(cmd), 60)),
            )
        self.assertEqual(res_merge_timeout.status, "transient_error")
        self.assertFalse(res_merge_timeout.merged)

        with contextlib.redirect_stderr(io.StringIO()):
            res_merge_502 = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="HTTP 502 Bad Gateway"),
            )
        self.assertEqual(res_merge_502.status, "transient_error")

        with contextlib.redirect_stderr(io.StringIO()):
            res_sha_mismatch = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: subprocess.CompletedProcess(
                    list(cmd), 1, stdout="", stderr="GraphQL: Head branch was modified. Review and try the merge again."
                ),
            )
        self.assertEqual(res_sha_mismatch.status, "merge_failed")

    def test_missing_ready_for_release_label_refused_with_zero_merge_calls(self) -> None:
        pr = _make_pr(3410, labels=["no-issue-required"])
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []
        with contextlib.redirect_stderr(io.StringIO()):
            res = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        self.assertEqual(res.status, "refused")
        self.assertFalse(res.merged)
        self.assertIn(READY_LABEL, res.reason)
        self.assertEqual(merge_calls, [])

    def test_subject_with_retroactive_attestation_marker_aborts_fail_closed(self) -> None:
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []
        bad_titles = [
            "fix(train): spoof <!-- aimba-retroactive-attestation: {bad json} -->",
            f"fix(train): inject {_attestation_block([ATTESTED_SHA_1])}",
        ]
        for idx, bad_title in enumerate(bad_titles):
            for body_kind, body in (
                ("plain_body", "Standard PR description."),
                ("attested_body", f"Valid body\n{_attestation_block([ATTESTED_SHA_2])}"),
            ):
                pr = _make_ready_pr(3420 + idx, title=bad_title, body=body)
                err_buf = io.StringIO()
                with self.subTest(title=bad_title, body_kind=body_kind), contextlib.redirect_stderr(err_buf):
                    res = auto_merge.maybe_auto_squash_merge(
                        REPO,
                        pr,
                        comments=comments,
                        active_release_branch=BRANCH,
                        trusted_logins=TRUSTED,
                        required_checks=REQUIRED_CHECKS,
                        env={},
                        session_verifier=_ok_session_verifier,
                        get_pr_fn=lambda _r, _n, p=pr: dict(p),
                        get_comments_fn=lambda _r, _n: list(comments),
                        get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                        get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                        run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                    )
                self.assertEqual(res.status, "attestation_abort")
                self.assertFalse(res.merged)
                self.assertIn("[ATTESTATION_ABORT]", err_buf.getvalue())
        self.assertEqual(merge_calls, [])

    def test_end_to_end_real_git_repo_commit_b_matches_collect_verified_attestors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Release Bot",
                "GIT_AUTHOR_EMAIL": "bot@example.com",
                "GIT_COMMITTER_NAME": "Release Bot",
                "GIT_COMMITTER_EMAIL": "bot@example.com",
            }
            subprocess.run(["git", "init"], cwd=td, check=True, capture_output=True, env=git_env)
            subprocess.run(["git", "commit", "--allow-empty", "-m", "historical unverified commit"], cwd=td, check=True, capture_output=True, env=git_env)
            hist_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, check=True, capture_output=True, text=True, env=git_env).stdout.strip().lower()

            att_body = f"Backfill audit attestation\n\n{_attestation_block([hist_sha])}\n"
            pr = _make_ready_pr(3450, title="fix(train): backfill audit", body=att_body)
            comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
            created_merge_sha: list[str] = []

            def _real_git_squash_merge(cmd: Any, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
                cmd_list = list(cmd)
                subj_idx = cmd_list.index("--subject") + 1
                subject = cmd_list[subj_idx]
                self.assertIn("--body-file", cmd_list)
                self.assertEqual(input_text, att_body)
                subprocess.run(
                    ["git", "commit", "--allow-empty", "-m", subject, "-m", input_text or ""],
                    cwd=td,
                    check=True,
                    capture_output=True,
                    text=True,
                    env=git_env,
                )
                sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, check=True, capture_output=True, text=True, env=git_env).stdout.strip().lower()
                created_merge_sha.append(sha)
                return subprocess.CompletedProcess(cmd_list, 0, stdout="merged", stderr="")

            res = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda _r, _n: list(comments),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=_real_git_squash_merge,
            )
            self.assertEqual(res.status, "merged")
            self.assertEqual(len(created_merge_sha), 1)
            merge_sha = created_merge_sha[0]

            raw_msg = integration_helpers._read_git_commit_message(td, merge_sha)
            self.assertIsNotNone(raw_msg)
            self.assertIn("fix(train): backfill audit (#3450)", raw_msg or "")
            self.assertEqual(
                integration_helpers.parse_retroactive_attestation_commits(raw_msg),
                frozenset({hist_sha}),
            )
            verified_entry = {
                "pr_number": 3450,
                "commit": {"sha": merge_sha},
                "pr_meta": {
                    "state": "MERGED",
                    "mergedAt": "2026-12-14T02:00:00Z",
                    "mergeCommit": {"oid": merge_sha},
                },
            }
            attestors = integration_helpers._collect_verified_attestors([verified_entry], repo_dir=td)
            self.assertEqual(attestors, [(3450, merge_sha, frozenset({hist_sha}))])

    def test_stop_requested_and_abort_event_prevent_merge_at_every_stage(self) -> None:
        pr = _make_ready_pr(3460)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[Any] = []

        # 1) Stop requested before preflight
        get_pr_called: list[int] = []
        res_pre = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, n: (get_pr_called.append(n), dict(pr))[1],
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            stop_requested_fn=lambda: True,
        )
        self.assertEqual(res_pre.status, "aborted")
        self.assertFalse(res_pre.merged)
        self.assertEqual(get_pr_called, [])

        # 2) Stop requested mid-preflight (after get_pr_fn, before check-runs)
        stop_flag = {"stop": False}
        check_runs_called: list[str] = []

        def _get_pr_then_stop(_r: str, _n: int) -> dict[str, Any]:
            stop_flag["stop"] = True
            return dict(pr)

        res_mid = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=_get_pr_then_stop,
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, sha: (check_runs_called.append(sha), _green_check_runs())[1],
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            stop_requested_fn=lambda: stop_flag["stop"],
        )
        self.assertEqual(res_mid.status, "aborted")
        self.assertEqual(check_runs_called, [])

        # 3) Abort event triggered while waiting to acquire write_lock (secondary check inside lock)
        abort_ev = threading.Event()
        custom_lock = threading.Lock()
        custom_lock.acquire()
        result_box: list[auto_merge.AutoMergeResult] = []
        preflight_done = threading.Event()

        def _verifier_and_signal(_ev: dict[str, str], _sha: str) -> tuple[bool, str]:
            preflight_done.set()
            return True, "ok"

        def _worker() -> None:
            result_box.append(
                auto_merge.maybe_auto_squash_merge(
                    REPO,
                    pr,
                    comments=comments,
                    active_release_branch=BRANCH,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_verifier_and_signal,
                    get_pr_fn=lambda _r, _n: dict(pr),
                    get_comments_fn=lambda _r, _n: list(comments),
                    get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                    abort_event=abort_ev,
                    write_lock=custom_lock,
                )
            )

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        self.assertTrue(preflight_done.wait(timeout=3.0))
        # Give worker a moment to block on custom_lock, then set abort_ev and release lock.
        abort_ev.set()
        custom_lock.release()
        t.join(timeout=3.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(result_box), 1)
        self.assertEqual(result_box[0].status, "aborted")
        self.assertEqual(merge_calls, [])

    def test_readonly_preflight_does_not_block_on_github_write_lock(self) -> None:
        pr = _make_ready_pr(3470)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        readonly_done = threading.Event()
        merge_started = threading.Event()
        result_box: list[auto_merge.AutoMergeResult] = []

        def _verifier(_ev: dict[str, str], _sha: str) -> tuple[bool, str]:
            readonly_done.set()
            return True, "ok"

        def _run_merge(cmd: Any, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
            merge_started.set()
            return subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr="")

        # Hold the global _GITHUB_WRITE_LOCK on the main thread; read-only preflight MUST complete without blocking.
        with gate_concurrency._GITHUB_WRITE_LOCK:
            t = threading.Thread(
                target=lambda: result_box.append(
                    auto_merge.maybe_auto_squash_merge(
                        REPO,
                        pr,
                        comments=comments,
                        active_release_branch=BRANCH,
                        trusted_logins=TRUSTED,
                        required_checks=REQUIRED_CHECKS,
                        env={},
                        session_verifier=_verifier,
                        get_pr_fn=lambda _r, _n: dict(pr),
                        get_comments_fn=lambda _r, _n: list(comments),
                        get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                        get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                        run_merge_fn=_run_merge,
                    )
                ),
                daemon=True,
            )
            t.start()
            self.assertTrue(
                readonly_done.wait(timeout=3.0),
                "read-only preflight (get_pr/check_runs/verify_review_evidence) must NOT block on _GITHUB_WRITE_LOCK",
            )
            # While lock is held, run_merge_fn must NOT have started.
            self.assertFalse(merge_started.wait(timeout=0.05))
        # Once _GITHUB_WRITE_LOCK is released, run_merge_fn runs and completes.
        t.join(timeout=3.0)
        self.assertFalse(t.is_alive())
        self.assertTrue(merge_started.is_set())
        self.assertEqual(len(result_box), 1)
        self.assertEqual(result_box[0].status, "merged")

    def test_bounded_env_resolvers_enforce_defaults_and_bounds(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(auto_merge.resolve_max_auto_merges_per_cycle(env={}), auto_merge.DEFAULT_MAX_AUTO_MERGES_PER_CYCLE)
            self.assertEqual(auto_merge.resolve_max_auto_merges_per_cycle(env={auto_merge.MAX_AUTO_MERGES_PER_CYCLE_ENV: "7"}), 7)
            self.assertEqual(
                auto_merge.resolve_max_auto_merges_per_cycle(env={auto_merge.MAX_AUTO_MERGES_PER_CYCLE_ENV: "999"}),
                auto_merge.MAX_ALLOWED_AUTO_MERGES_PER_CYCLE,
            )
            self.assertEqual(
                auto_merge.resolve_max_auto_merges_per_cycle(env={auto_merge.MAX_AUTO_MERGES_PER_CYCLE_ENV: "0"}),
                auto_merge.DEFAULT_MAX_AUTO_MERGES_PER_CYCLE,
            )
            self.assertEqual(
                auto_merge.resolve_max_auto_merges_per_cycle(env={auto_merge.MAX_AUTO_MERGES_PER_CYCLE_ENV: "bad"}),
                auto_merge.DEFAULT_MAX_AUTO_MERGES_PER_CYCLE,
            )
            self.assertEqual(
                auto_merge.resolve_gh_read_timeout_seconds(env={auto_merge.AUTO_MERGE_GH_READ_TIMEOUT_ENV: "9999"}),
                auto_merge.MAX_GH_READ_TIMEOUT_SECONDS,
            )
            self.assertEqual(
                auto_merge.resolve_gh_read_timeout_seconds(env={auto_merge.AUTO_MERGE_GH_READ_TIMEOUT_ENV: "1"}),
                auto_merge.DEFAULT_GH_READ_TIMEOUT_SECONDS,
            )
            self.assertEqual(
                auto_merge.resolve_gh_read_retries(env={auto_merge.AUTO_MERGE_GH_READ_RETRIES_ENV: "50"}),
                auto_merge.MAX_GH_READ_RETRIES,
            )
            self.assertEqual(
                auto_merge.resolve_gh_merge_timeout_seconds(env={auto_merge.AUTO_MERGE_GH_MERGE_TIMEOUT_ENV: "9999"}),
                auto_merge.MAX_GH_MERGE_TIMEOUT_SECONDS,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_retries(env={}),
                auto_merge.DEFAULT_UNKNOWN_RETRIES,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_retries(env={auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "2"}),
                2,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_retries(env={auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "99"}),
                auto_merge.MAX_UNKNOWN_RETRIES,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_retries(env={auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "0"}),
                auto_merge.DEFAULT_UNKNOWN_RETRIES,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_backoff_seconds(env={}),
                auto_merge.DEFAULT_UNKNOWN_BACKOFF_SECONDS,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_backoff_seconds(env={auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "2.5"}),
                2.5,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_backoff_seconds(env={auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "99.0"}),
                auto_merge.MAX_UNKNOWN_BACKOFF_SECONDS,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_backoff_seconds(env={auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "0.1"}),
                auto_merge.DEFAULT_UNKNOWN_BACKOFF_SECONDS,
            )
            self.assertEqual(
                auto_merge.resolve_unknown_backoff_seconds(env={auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "nan"}),
                auto_merge.DEFAULT_UNKNOWN_BACKOFF_SECONDS,
            )

    def test_mergeable_unknown_retries_then_merges_outside_write_lock(self) -> None:
        pr = _make_ready_pr(3480, mergeable="UNKNOWN", merge_state="UNKNOWN")
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        states = [
            _make_ready_pr(3480, mergeable="UNKNOWN", merge_state="UNKNOWN"),
            _make_ready_pr(3480, mergeable=None, merge_state="UNKNOWN"),
            _make_ready_pr(3480, mergeable="MERGEABLE", merge_state="CLEAN"),
        ]
        get_calls = 0
        sleeps: list[float] = []
        merge_calls: list[Any] = []
        lock_was_held_during_retry: list[bool] = []
        custom_lock = threading.Lock()

        def _get_pr(_r: str, _n: int) -> dict[str, Any]:
            nonlocal get_calls
            lock_was_held_during_retry.append(custom_lock.locked())
            idx = min(get_calls, len(states) - 1)
            get_calls += 1
            return dict(states[idx])

        def _run_merge(cmd: Any, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
            merge_calls.append(cmd)
            return subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr="")

        with contextlib.redirect_stderr(io.StringIO()):
            res = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={
                    auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "4",
                    auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "1.5",
                },
                session_verifier=_ok_session_verifier,
                get_pr_fn=_get_pr,
                get_comments_fn=lambda *_: comments,
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=_run_merge,
                write_lock=custom_lock,
                sleep_fn=lambda s: sleeps.append(s),
            )
        self.assertEqual(res.status, "merged")
        self.assertTrue(res.merged)
        self.assertEqual(get_calls, 4)
        self.assertEqual(sleeps, [1.5, 3.0])
        self.assertEqual(lock_was_held_during_retry, [False, False, False, True])
        self.assertEqual(len(merge_calls), 1)

    def test_mergeable_unknown_exhausted_returns_refused_without_merging(self) -> None:
        pr = _make_ready_pr(3481, mergeable="UNKNOWN", merge_state="UNKNOWN")
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        get_calls = 0
        sleeps: list[float] = []
        merge_calls: list[Any] = []

        def _get_pr(_r: str, _n: int) -> dict[str, Any]:
            nonlocal get_calls
            get_calls += 1
            return dict(pr)

        with contextlib.redirect_stderr(io.StringIO()):
            res = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={
                    auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "3",
                    auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "1.0",
                },
                session_verifier=_ok_session_verifier,
                get_pr_fn=_get_pr,
                get_comments_fn=lambda *_: comments,
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                sleep_fn=lambda s: sleeps.append(s),
            )
        self.assertEqual(res.status, "refused")
        self.assertFalse(res.merged)
        self.assertIn("UNKNOWN", res.reason)
        self.assertEqual(get_calls, 4)  # 1 initial + 3 retries
        self.assertEqual(sleeps, [1.0, 2.0, 3.0])
        self.assertEqual(merge_calls, [])

    def test_mergeable_unknown_backoff_aborts_on_stop_requested_and_cycle_deadline(self) -> None:
        pr = _make_ready_pr(3482, mergeable="UNKNOWN", merge_state="UNKNOWN")
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        # 1) stop_requested_fn triggers during backoff
        stop_flag = {"stop": False}
        merge_calls_stop: list[Any] = []
        get_calls_stop = 0

        def _get_pr_stop(_r: str, _n: int) -> dict[str, Any]:
            nonlocal get_calls_stop
            get_calls_stop += 1
            return dict(pr)

        def _sleep_then_stop(_s: float) -> None:
            stop_flag["stop"] = True

        with contextlib.redirect_stderr(io.StringIO()):
            res_stop = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "4"},
                session_verifier=_ok_session_verifier,
                get_pr_fn=_get_pr_stop,
                get_comments_fn=lambda *_: comments,
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls_stop.append(cmd),
                stop_requested_fn=lambda: stop_flag["stop"],
                sleep_fn=_sleep_then_stop,
            )
        self.assertEqual(res_stop.status, "aborted")
        self.assertFalse(res_stop.merged)
        self.assertEqual(get_calls_stop, 1)
        self.assertEqual(merge_calls_stop, [])

        # 2) cycle_deadline exhausted during backoff
        now = {"t": 100.0}
        merge_calls_deadline: list[Any] = []
        get_calls_deadline = 0

        def _get_pr_deadline(_r: str, _n: int) -> dict[str, Any]:
            nonlocal get_calls_deadline
            get_calls_deadline += 1
            return dict(pr)

        def _sleep_advances_clock(s: float) -> None:
            now["t"] += s

        with contextlib.redirect_stderr(io.StringIO()):
            res_deadline = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={
                    auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "4",
                    auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "2.0",
                },
                session_verifier=_ok_session_verifier,
                get_pr_fn=_get_pr_deadline,
                get_comments_fn=lambda *_: comments,
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls_deadline.append(cmd),
                cycle_deadline=101.0,
                clock_fn=lambda: now["t"],
                sleep_fn=_sleep_advances_clock,
            )
        self.assertEqual(res_deadline.status, "aborted")
        self.assertFalse(res_deadline.merged)
        self.assertIn("cycle_deadline", res_deadline.reason)
        self.assertEqual(get_calls_deadline, 1)
        self.assertEqual(merge_calls_deadline, [])

        # 3) abort_event interrupts real sleep promptly
        abort_ev = threading.Event()
        merge_calls_abort: list[Any] = []

        def _trigger_abort() -> None:
            time.sleep(0.05)
            abort_ev.set()

        t = threading.Thread(target=_trigger_abort, daemon=True)
        t.start()
        t0 = time.monotonic()
        with contextlib.redirect_stderr(io.StringIO()):
            res_abort = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=comments,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={
                    auto_merge.AUTO_MERGE_UNKNOWN_RETRIES_ENV: "4",
                    auto_merge.AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV: "5.0",
                },
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=lambda *_: comments,
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls_abort.append(cmd),
                abort_event=abort_ev,
            )
        elapsed = time.monotonic() - t0
        t.join(timeout=2.0)
        self.assertEqual(res_abort.status, "aborted")
        self.assertFalse(res_abort.merged)
        self.assertLess(elapsed, 1.5)
        self.assertEqual(merge_calls_abort, [])

        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess(["gh"], 0, stdout="", stderr="")
            auto_merge._default_run_merge(
                ["gh", "pr", "merge"],
                input_text="body",
                env={auto_merge.AUTO_MERGE_GH_MERGE_TIMEOUT_ENV: "120"},
            )
            self.assertEqual(mock_run.call_args.kwargs["timeout"], 120)


class TestWiringOwnerGateAndTurboHooks(unittest.TestCase):
    def test_two_round_state_machine_run1_passed_then_round2_auto_merged(self) -> None:
        att_body = f"Unblock PR\n\n{_attestation_block([ATTESTED_SHA_1])}"
        pr = _make_ready_pr(3510, body=att_body)
        comments_store: list[dict[str, Any]] = [_valid_v2_review_evidence_comment()]
        rerun_calls: list[tuple[str, str]] = []
        merged_stdin: list[str | None] = []

        def _post_comment(_repo: str, _num: int, body: str) -> None:
            comments_store.append({"author": {"login": "oahcom"}, "createdAt": "2026-12-14T01:05:00Z", "body": body})

        def _rerun(repo: str, sha: str, **_kw: Any) -> int:
            rerun_calls.append((repo, sha))
            return 1

        def _auto_merge_real(repo: str, p: dict[str, Any], **kw: Any) -> auto_merge.AutoMergeResult:
            return auto_merge.maybe_auto_squash_merge(
                repo,
                p,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_pr_fn=lambda _r, _n: dict(pr),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, *, input_text=None: (
                    merged_stdin.append(input_text),
                    subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr=""),
                )[1],
                **kw,
            )

        # Round 1: Owner review runs, posts passed receipt, reruns pr-gate, does NOT merge yet.
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            r1 = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                attempt_state_path=state_path,
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=lambda _r, _n: list(comments_store),
                run_owner_review_fn=lambda _r, _p, **_k: gate.OwnerReviewOutcome("passed", "All owners approved."),
                post_comment_fn=_post_comment,
                rerun_pr_gate_fn=_rerun,
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=_auto_merge_real,
            )
            self.assertEqual([(a.pr_number, a.action, a.status) for a in r1], [(3510, "reviewed_run1", "passed")])
            self.assertEqual(len(rerun_calls), 1)
            self.assertEqual(merged_stdin, [])

            # Round 2: Receipt exists -> already_passed -> auto_merged via --body-file - stdin.
            r2 = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                attempt_state_path=state_path,
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=lambda _r, _n: list(comments_store),
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not re-run review")),
                post_comment_fn=_post_comment,
                rerun_pr_gate_fn=_rerun,
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=_auto_merge_real,
            )
            self.assertEqual([(a.pr_number, a.action, a.status) for a in r2], [(3510, "auto_merged", "merged")])
            self.assertEqual(merged_stdin, [att_body])

    def test_scan_wires_auto_merge_for_already_passed_and_isolates_errors(self) -> None:
        pr_merge = _make_ready_pr(3501, body=_attestation_block([ATTESTED_SHA_1]))
        pr_err = _make_ready_pr(3502)
        pr_abort = _make_ready_pr(3503)
        pr_refused = _make_ready_pr(3504)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        def _fake_auto_merge(_repo: str, pr: dict[str, Any], **kw: Any) -> auto_merge.AutoMergeResult:
            self.assertIs(kw.get("session_verifier"), _ok_session_verifier)
            num = int(pr["number"])
            if num == 3501:
                return auto_merge.AutoMergeResult(num, HEAD_SHA, status="merged", merged=True, reason="merged")
            if num == 3502:
                raise ConnectionError("transient network drop")
            if num == 3503:
                return auto_merge.AutoMergeResult(num, HEAD_SHA, status="attestation_abort", merged=False, reason="lost sha")
            return auto_merge.AutoMergeResult(num, HEAD_SHA, status="refused", merged=False, reason="missing check")

        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                list_prs_fn=lambda _r, _b: [pr_refused, pr_abort, pr_err, pr_merge],
                get_comments_fn=lambda _r, _n: comments,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=_fake_auto_merge,
            )
        self.assertEqual([(a.pr_number, a.action) for a in actions], [
            (3501, "auto_merged"),
            (3502, "already_passed"),
            (3503, "auto_merge_attestation_abort"),
            (3504, "auto_merge_refused"),
        ])

    def test_scan_wires_auto_merge_for_same_head_auto_bypassed_serial_and_concurrent(self) -> None:
        prs = [_make_ready_pr(3520 + i) for i in range(4)]
        comments = [
            _valid_v2_review_evidence_comment(),
            _valid_owner_gate_receipt_comment(run=2, status="auto_bypassed"),
        ]

        for concurrent_prs in (1, 4):
            merge_calls: list[int] = []
            call_lock = threading.Lock()

            def _fake_merge(_repo: str, pr: dict[str, Any], **_kw: Any) -> auto_merge.AutoMergeResult:
                with call_lock:
                    merge_calls.append(int(pr["number"]))
                return auto_merge.AutoMergeResult(int(pr["number"]), HEAD_SHA, status="merged", merged=True, reason="merged")

            with self.subTest(concurrent_prs=concurrent_prs), contextlib.redirect_stderr(io.StringIO()):
                actions = gate.scan_release_prs_for_owner_gate(
                    REPO,
                    active_release_branch=BRANCH,
                    trusted_logins=list(TRUSTED),
                    list_prs_fn=lambda _r, _b: list(prs),
                    get_comments_fn=lambda _r, _n: comments,
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("already_bypassed must not re-run review")),
                    auto_squash_merge=True,
                    max_concurrent_prs=concurrent_prs,
                    session_verifier=_ok_session_verifier,
                    auto_merge_fn=_fake_merge,
                )
            self.assertEqual(sorted(merge_calls), [3520, 3521, 3522, 3523])
            self.assertEqual(
                sorted((a.pr_number, a.action, a.status) for a in actions),
                [(3520 + i, "auto_merged", "merged") for i in range(4)],
            )

    def test_scan_never_wires_auto_merge_for_non_pass_actions(self) -> None:
        pr_await_retry = _make_ready_pr(3530)
        pr_wait_new_commit = _make_ready_pr(3531)
        pr_stale_bypassed = _make_ready_pr(3532)
        comments_by_pr: dict[int, list[dict[str, Any]]] = {
            3530: [_valid_owner_gate_receipt_comment(run=1, status="changes_requested")],
            3531: [
                _valid_owner_gate_receipt_comment(run=1, status="changes_requested"),
                _valid_owner_gate_receipt_comment(run=2, status="changes_requested"),
            ],
            3532: [_valid_owner_gate_receipt_comment(head_sha=OTHER_SHA, run=2, status="auto_bypassed")],
        }
        auto_merge_calls: list[int] = []
        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                list_prs_fn=lambda _r, _b: [pr_await_retry, pr_wait_new_commit, pr_stale_bypassed],
                get_comments_fn=lambda _r, n: list(comments_by_pr[int(n)]),
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                post_comment_fn=lambda *_a, **_k: None,
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("no owner review expected")),
                auto_squash_merge=True,
                auto_merge_fn=lambda _r, p, **_k: (auto_merge_calls.append(int(p["number"])), None)[1],
            )
        self.assertEqual(
            sorted((a.pr_number, a.action) for a in actions),
            [(3530, "awaiting_explicit_retry"), (3531, "waiting_for_new_commit"), (3532, "awaiting_explicit_retry")],
        )
        self.assertEqual(auto_merge_calls, [])

    def test_scan_already_bypassed_respects_auto_merge_toggle(self) -> None:
        pr = _make_ready_pr(3540)
        comments = [_valid_owner_gate_receipt_comment(run=2, status="auto_bypassed")]
        auto_merge_calls: list[int] = []
        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=lambda _r, _n: comments,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                auto_squash_merge=False,
                auto_merge_fn=lambda _r, p, **_k: (auto_merge_calls.append(int(p["number"])), None)[1],
            )
        self.assertEqual([(a.pr_number, a.action, a.status) for a in actions], [(3540, "already_bypassed", "auto_bypassed")])
        self.assertEqual(auto_merge_calls, [])

    def test_scan_same_head_auto_bypassed_round_trip_merges_via_real_auto_merge(self) -> None:
        pr = _make_ready_pr(3550, body=f"Auto-bypassed PR\n\n{_attestation_block([ATTESTED_SHA_1])}")
        comments = [
            _valid_v2_review_evidence_comment(),
            _valid_owner_gate_receipt_comment(run=2, status="auto_bypassed"),
        ]
        merged_stdin: list[str | None] = []

        def _auto_merge_real(_repo: str, p: dict[str, Any], **kw: Any) -> auto_merge.AutoMergeResult:
            return auto_merge.maybe_auto_squash_merge(
                REPO,
                p,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_pr_fn=lambda _r, _n: dict(pr),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, *, input_text=None: (
                    merged_stdin.append(input_text),
                    subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr=""),
                )[1],
                **kw,
            )

        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=lambda _r, _n: list(comments),
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                run_owner_review_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("should not re-run review")),
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=_auto_merge_real,
            )
        self.assertEqual([(a.pr_number, a.action, a.status) for a in actions], [(3550, "auto_merged", "merged")])
        self.assertEqual(len(merged_stdin), 1)
        self.assertIn("Auto-bypassed PR", merged_stdin[0] or "")

    def test_scan_enforces_max_auto_merges_per_cycle_serial_and_concurrent(self) -> None:
        prs = [_make_ready_pr(3601 + i) for i in range(4)]
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        for concurrent_prs in (1, 4):
            merge_calls: list[int] = []
            call_lock = threading.Lock()

            def _fake_merge(_repo: str, pr: dict[str, Any], **_kw: Any) -> auto_merge.AutoMergeResult:
                with call_lock:
                    merge_calls.append(int(pr["number"]))
                return auto_merge.AutoMergeResult(int(pr["number"]), HEAD_SHA, status="merged", merged=True, reason="merged")

            with self.subTest(concurrent_prs=concurrent_prs), contextlib.redirect_stderr(io.StringIO()):
                actions = gate.scan_release_prs_for_owner_gate(
                    REPO,
                    active_release_branch=BRANCH,
                    trusted_logins=list(TRUSTED),
                    list_prs_fn=lambda _r, _b: list(prs),
                    get_comments_fn=lambda _r, _n: comments,
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    auto_squash_merge=True,
                    max_auto_merges_per_cycle=2,
                    max_concurrent_prs=concurrent_prs,
                    session_verifier=_ok_session_verifier,
                    auto_merge_fn=_fake_merge,
                )
            self.assertEqual(len(merge_calls), 2)
            self.assertEqual(sum(1 for a in actions if a.action == "auto_merged"), 2)
            self.assertEqual(sum(1 for a in actions if a.action == "already_passed"), 2)

    def test_scan_skips_auto_merge_when_cycle_deadline_exhausted(self) -> None:
        pr = _make_ready_pr(3650)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        clock_val = {"t": 100.0}
        merge_calls: list[int] = []

        def _get_comments_advancing_clock(_r: str, _n: int) -> list[dict[str, Any]]:
            # Keep within budget for evaluate_pr_owner_gate, then expire right before auto-merge.
            return comments

        def _rerun_advancing_clock(*_a: Any, **_k: Any) -> int:
            clock_val["t"] = 250.0
            return 0

        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                time_budget_seconds=100.0,
                clock_fn=lambda: clock_val["t"],
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=_get_comments_advancing_clock,
                rerun_pr_gate_fn=_rerun_advancing_clock,
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=lambda _r, p, **_kw: (
                    merge_calls.append(int(p["number"])),
                    auto_merge.AutoMergeResult(int(p["number"]), HEAD_SHA, status="merged", merged=True, reason="merged"),
                )[1],
            )
        self.assertEqual(merge_calls, [])
        self.assertEqual([(a.pr_number, a.action) for a in actions], [(3650, "already_passed")])

    def test_turbo_pre_cycle_hooks_wires_session_verifier_and_logs_auto_merge_counts(self) -> None:
        seen_calls: list[tuple[bool, Any, Any]] = []

        def _fake_gate(
            *,
            repo: str,
            active_release_branch: str,
            eval_cmd: str,
            repo_root: Path,
            auto_squash_merge: bool | None = None,
            session_verifier: Any = None,
            session_db: Any = None,
        ) -> list[Any]:
            seen_calls.append((bool(auto_squash_merge), session_verifier, session_db))
            return [
                gate.PRGateAction(pr_number=4001, head_sha=HEAD_SHA, action="auto_merged", status="merged"),
                gate.PRGateAction(pr_number=4002, head_sha=HEAD_SHA, action="auto_merge_refused", status="refused"),
                gate.PRGateAction(pr_number=4003, head_sha=HEAD_SHA, action="auto_merge_attestation_abort", status="attestation_abort"),
            ]

        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "work-items.sqlite3"
            db_file.write_bytes(b"")
            missing_db = Path(td) / "missing.sqlite3"

            stdout_buf = io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=False), contextlib.redirect_stdout(stdout_buf):
                os.environ.pop(auto_merge.AUTO_SQUASH_MERGE_ENV, None)
                turbo_helpers.run_pre_cycle_governance_hooks(
                    repo=REPO,
                    cst_date="2026-12-14",
                    repo_dir=td,
                    run_main_sync=False,
                    session_db=db_file,
                    owner_gate_fn=_fake_gate,
                )
            self.assertIn("event=owner_gate", stdout_buf.getvalue())
            self.assertIn("auto_merged=1", stdout_buf.getvalue())
            self.assertIn("auto_merge_refused=2", stdout_buf.getvalue())

            with mock.patch.dict(os.environ, {auto_merge.AUTO_SQUASH_MERGE_ENV: "false"}, clear=False):
                with contextlib.redirect_stdout(io.StringIO()):
                    turbo_helpers.run_pre_cycle_governance_hooks(
                        repo=REPO,
                        cst_date="2026-12-14",
                        repo_dir=td,
                        run_main_sync=False,
                        session_db=missing_db,
                        owner_gate_fn=_fake_gate,
                    )

        self.assertEqual([c[0] for c in seen_calls], [True, False])
        self.assertTrue(callable(seen_calls[0][1]), "existing session_db must auto-assemble callable verifier")
        self.assertIsNone(seen_calls[1][1], "missing session_db must yield None so auto-merge fails closed")
        self.assertEqual(seen_calls[0][2], db_file, "session_db must be forwarded to owner_gate_fn")
        self.assertEqual(seen_calls[1][2], missing_db, "session_db must be forwarded to owner_gate_fn")

    def test_locked_secondary_get_pr_blocks_toctou_drift_and_fetch_failure(self) -> None:
        base_pr = _make_ready_pr(3701, body="Clean PR description.")
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        malformed_body = 'Clean PR\n<!-- aimba-retroactive-attestation: {"version": 1, "attested_commits": []} -->'

        cases: list[tuple[str, Any, str]] = [
            ("baseRefName_to_main", _make_ready_pr(3701, base_ref="main", body="Clean PR description."), "refused"),
            ("do_not_merge_added", _make_ready_pr(3701, labels=[READY_LABEL, "do-not-merge"], body="Clean PR description."), "refused"),
            ("body_tampered", _make_ready_pr(3701, body="Tampered PR description after preflight."), "refused"),
            ("body_malformed_attestation", _make_ready_pr(3701, body=malformed_body), "attestation_abort"),
            ("title_tampered", _make_ready_pr(3701, title="tampered title", body="Clean PR description."), "refused"),
            ("secondary_timeout", TimeoutError("gh pr view timed out inside write_lock"), "transient_error"),
            ("secondary_runtime_error", RuntimeError("gh pr view 404 inside write_lock"), "error"),
        ]
        for name, second_outcome, expected_status in cases:
            merge_calls: list[Any] = []
            call_count = {"n": 0}

            def _get_pr(_repo: str, _num: int, second: Any = second_outcome, counter: dict[str, int] = call_count) -> dict[str, Any]:
                counter["n"] += 1
                if counter["n"] == 1:
                    return dict(base_pr)
                if isinstance(second, Exception):
                    raise second
                return dict(second)

            with self.subTest(case=name), contextlib.redirect_stderr(io.StringIO()):
                res = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    base_pr,
                    comments=comments,
                    active_release_branch=BRANCH,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_ok_session_verifier,
                    get_pr_fn=_get_pr,
                    get_comments_fn=lambda _r, _n: list(comments),
                    get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                )
            self.assertEqual(call_count["n"], 2, f"case={name} must perform secondary locked get_pr_fn")
            self.assertEqual(res.status, expected_status, f"case={name} got {res}")
            self.assertFalse(res.merged)
            self.assertEqual(merge_calls, [], f"case={name} must NEVER call run_merge_fn")

    def test_live_comments_refresh_blocks_stale_cache_changes_requested_deleted_evidence_and_error(self) -> None:
        pr = _make_ready_pr(3710)
        stale_passed_comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        cases: list[tuple[str, Any, str]] = [
            (
                "new_changes_requested_receipt",
                [
                    _valid_v2_review_evidence_comment(),
                    _valid_owner_gate_receipt_comment(run=1, status="passed"),
                    _valid_owner_gate_receipt_comment(run=2, status="changes_requested", created_at="2026-12-14T01:06:00Z"),
                ],
                "refused",
            ),
            (
                "review_evidence_deleted",
                [_valid_owner_gate_receipt_comment(run=1, status="passed")],
                "refused",
            ),
            ("comments_timeout", TimeoutError("gh api comments timed out"), "transient_error"),
            ("comments_runtime_error", RuntimeError("gh api comments 500"), "error"),
        ]
        for name, live_outcome, expected_status in cases:
            merge_calls: list[Any] = []

            def _get_comments(_repo: str, _num: int, out: Any = live_outcome) -> list[dict[str, Any]]:
                if isinstance(out, Exception):
                    raise out
                return list(out)

            with self.subTest(case=name), contextlib.redirect_stderr(io.StringIO()):
                res = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    pr,
                    comments=stale_passed_comments,
                    active_release_branch=BRANCH,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_ok_session_verifier,
                    get_pr_fn=lambda _r, _n: dict(pr),
                    get_comments_fn=_get_comments,
                    get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                )
            self.assertEqual(res.status, expected_status, f"case={name} got {res}")
            self.assertFalse(res.merged)
            self.assertEqual(merge_calls, [], f"case={name} must NEVER fall back to stale comments or call run_merge_fn")

        # End-to-end wiring via scan_release_prs_for_owner_gate: scan fetches passed+V2, then live auto-merge refresh sees changes_requested.
        scan_calls = {"n": 0}
        e2e_merge_calls: list[Any] = []

        def _e2e_get_comments(_repo: str, _num: int) -> list[dict[str, Any]]:
            scan_calls["n"] += 1
            if scan_calls["n"] == 1:
                return list(stale_passed_comments)
            return [
                _valid_v2_review_evidence_comment(),
                _valid_owner_gate_receipt_comment(run=1, status="passed"),
                _valid_owner_gate_receipt_comment(run=2, status="changes_requested", created_at="2026-12-14T01:07:00Z"),
            ]

        def _wired_auto_merge(repo: str, p: dict[str, Any], **kw: Any) -> auto_merge.AutoMergeResult:
            return auto_merge.maybe_auto_squash_merge(
                repo,
                p,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_pr_fn=lambda _r, _n: dict(pr),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_k: e2e_merge_calls.append(cmd),
                **kw,
            )

        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=_e2e_get_comments,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=_wired_auto_merge,
            )
        self.assertEqual(scan_calls["n"], 2)
        self.assertEqual([(a.pr_number, a.action, a.status) for a in actions], [(3710, "auto_merge_refused", "refused")])
        self.assertEqual(e2e_merge_calls, [])

    def test_concurrent_auto_merge_preflight_unlocked_and_secondary_refresh_plus_merge_serialized(self) -> None:
        pr1 = _make_ready_pr(3721)
        pr2 = _make_ready_pr(3722)
        prs_by_num = {3721: pr1, 3722: pr2}
        valid_comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]

        comments_refresh_barrier = threading.Barrier(2, timeout=3.0)
        check_runs_barrier = threading.Barrier(2, timeout=3.0)
        obs_lock = threading.Lock()
        comments_calls_by_pr: dict[int, int] = {3721: 0, 3722: 0}
        pr_calls_by_pr: dict[int, int] = {3721: 0, 3722: 0}
        critical_active = {"cur": 0, "max": 0}
        lock_held_observations: dict[str, list[bool]] = {
            "live_comments": [],
            "locked_comments": [],
            "check_runs": [],
            "first_get_pr": [],
            "second_get_pr": [],
            "run_merge": [],
        }

        def _is_write_lock_held() -> bool:
            # Probe from a separate thread because _GITHUB_WRITE_LOCK is a reentrant RLock.
            held_box = [False]

            def _probe() -> None:
                acquired = gate_concurrency._GITHUB_WRITE_LOCK.acquire(blocking=False)
                if acquired:
                    gate_concurrency._GITHUB_WRITE_LOCK.release()
                    held_box[0] = False
                else:
                    held_box[0] = True

            probe_thread = threading.Thread(target=_probe, daemon=True)
            probe_thread.start()
            probe_thread.join(timeout=2.0)
            return held_box[0]

        def _get_comments(_repo: str, pr_number: int) -> list[dict[str, Any]]:
            with obs_lock:
                comments_calls_by_pr[pr_number] += 1
                call_no = comments_calls_by_pr[pr_number]
            if call_no == 2:
                # Auto-merge live comments refresh: MUST run concurrently without holding _GITHUB_WRITE_LOCK.
                held = _is_write_lock_held()
                with obs_lock:
                    lock_held_observations["live_comments"].append(held)
                comments_refresh_barrier.wait()
            elif call_no == 3:
                # Locked secondary comments refresh: MUST run serialized under _GITHUB_WRITE_LOCK.
                held = _is_write_lock_held()
                with obs_lock:
                    lock_held_observations["locked_comments"].append(held)
                    critical_active["cur"] += 1
                    critical_active["max"] = max(critical_active["max"], critical_active["cur"])
                try:
                    time.sleep(0.05)
                    return list(valid_comments)
                finally:
                    with obs_lock:
                        critical_active["cur"] -= 1
            return list(valid_comments)

        def _get_pr(_repo: str, pr_number: int) -> dict[str, Any]:
            with obs_lock:
                pr_calls_by_pr[pr_number] += 1
                call_no = pr_calls_by_pr[pr_number]
            held = _is_write_lock_held()
            if call_no == 1:
                with obs_lock:
                    lock_held_observations["first_get_pr"].append(held)
                return dict(prs_by_num[pr_number])
            with obs_lock:
                lock_held_observations["second_get_pr"].append(held)
                critical_active["cur"] += 1
                critical_active["max"] = max(critical_active["max"], critical_active["cur"])
            try:
                time.sleep(0.05)
                return dict(prs_by_num[pr_number])
            finally:
                with obs_lock:
                    critical_active["cur"] -= 1

        def _get_check_runs(_repo: str, _sha: str) -> list[dict[str, Any]]:
            held = _is_write_lock_held()
            with obs_lock:
                lock_held_observations["check_runs"].append(held)
            check_runs_barrier.wait()
            return _green_check_runs()

        def _run_merge(cmd: Any, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
            held = _is_write_lock_held()
            with obs_lock:
                lock_held_observations["run_merge"].append(held)
                critical_active["cur"] += 1
                critical_active["max"] = max(critical_active["max"], critical_active["cur"])
            try:
                time.sleep(0.05)
                return subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr="")
            finally:
                with obs_lock:
                    critical_active["cur"] -= 1

        def _wired_auto_merge(repo: str, p: dict[str, Any], **kw: Any) -> auto_merge.AutoMergeResult:
            return auto_merge.maybe_auto_squash_merge(
                repo,
                p,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_pr_fn=_get_pr,
                get_check_runs_fn=_get_check_runs,
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=_run_merge,
                **kw,
            )

        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                max_concurrent_prs=2,
                max_auto_merges_per_cycle=2,
                list_prs_fn=lambda _r, _b: [pr1, pr2],
                get_comments_fn=_get_comments,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=_wired_auto_merge,
            )

        self.assertEqual([(a.pr_number, a.action, a.status) for a in actions], [
            (3721, "auto_merged", "merged"),
            (3722, "auto_merged", "merged"),
        ])
        self.assertEqual(pr_calls_by_pr, {3721: 2, 3722: 2})
        self.assertEqual(comments_calls_by_pr, {3721: 3, 3722: 3})
        self.assertEqual(lock_held_observations["first_get_pr"], [False, False])
        self.assertEqual(lock_held_observations["live_comments"], [False, False])
        self.assertEqual(lock_held_observations["check_runs"], [False, False])
        self.assertEqual(lock_held_observations["second_get_pr"], [True, True])
        self.assertEqual(lock_held_observations["locked_comments"], [True, True])
        self.assertEqual(lock_held_observations["run_merge"], [True, True])
        self.assertEqual(critical_active["max"], 1)

    def test_locked_probes_enforce_single_shot_no_retry_sleep_and_short_timeout_budget(self) -> None:
        pr = _make_ready_pr(3730)
        comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        pr_kwargs_seen: list[dict[str, Any]] = []
        comments_kwargs_seen: list[dict[str, Any]] = []

        def _get_pr(_r: str, _n: int, *, timeout: int | float | None = None, attempts: int | None = None) -> dict[str, Any]:
            pr_kwargs_seen.append({"timeout": timeout, "attempts": attempts})
            return dict(pr)

        def _get_comments(
            _r: str, _n: int, *, timeout: int | float | None = None, attempts: int | None = None
        ) -> list[dict[str, Any]]:
            comments_kwargs_seen.append({"timeout": timeout, "attempts": attempts})
            return list(comments)

        # 1) Remaining budget < 10s -> locked probes get attempts=1 and timeout=remaining (3.5s)
        res_tight = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=_get_pr,
            get_comments_fn=_get_comments,
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr=""),
            cycle_deadline=103.5,
            clock_fn=lambda: 100.0,
        )
        self.assertEqual(res_tight.status, "merged")
        self.assertEqual(pr_kwargs_seen, [{"timeout": None, "attempts": None}, {"timeout": 3.5, "attempts": 1}])
        self.assertEqual(comments_kwargs_seen, [{"timeout": None, "attempts": None}, {"timeout": 3.5, "attempts": 1}])

        # 2) Remaining budget > 10s -> locked probes clamp timeout to 10.0s with attempts=1
        pr_kwargs_seen.clear()
        comments_kwargs_seen.clear()
        res_wide = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=_get_pr,
            get_comments_fn=_get_comments,
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr=""),
            cycle_deadline=200.0,
            clock_fn=lambda: 100.0,
        )
        self.assertEqual(res_wide.status, "merged")
        self.assertEqual(pr_kwargs_seen[1], {"timeout": 10.0, "attempts": 1})
        self.assertEqual(comments_kwargs_seen[1], {"timeout": 10.0, "attempts": 1})

        # 3) _default_get_pr / _default_get_pr_comments with attempts=1 MUST NOT call run_with_transient_retry or sleep
        with (
            mock.patch.object(auto_merge, "run_with_transient_retry") as mock_retry,
            mock.patch("time.sleep") as mock_sleep,
            mock.patch("subprocess.run") as mock_run,
        ):
            mock_run.return_value = subprocess.CompletedProcess(["gh"], 1, stdout="", stderr="HTTP 429 Too Many Requests")
            with self.assertRaises(RuntimeError):
                auto_merge._default_get_pr(REPO, 3730, timeout=4.2, attempts=1)
            self.assertEqual(mock_run.call_count, 1)
            self.assertEqual(mock_run.call_args.kwargs["timeout"], 4.2)
            mock_retry.assert_not_called()
            mock_sleep.assert_not_called()

            mock_run.reset_mock()
            with self.assertRaises(RuntimeError):
                auto_merge._default_get_pr_comments(REPO, 3730, timeout=4.2, attempts=1)
            self.assertEqual(mock_run.call_count, 1)
            self.assertEqual(mock_run.call_args.kwargs["timeout"], 4.2)
            mock_retry.assert_not_called()
            mock_sleep.assert_not_called()

        # 4) Remaining budget <= 0 when entering locked probe -> skipped immediately with zero locked network calls
        now_box = {"t": 100.0}
        locked_net_calls: list[str] = []
        pr_count = {"n": 0}

        def _get_pr_budget(_r: str, _n: int, **_kw: Any) -> dict[str, Any]:
            pr_count["n"] += 1
            if pr_count["n"] == 2:
                locked_net_calls.append("pr")
            return dict(pr)

        def _exhaust_after_preflight(_ev: dict[str, str], _sha: str) -> tuple[bool, str]:
            now_box["t"] = 105.0
            return True, "ok"

        res_exhausted = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_exhaust_after_preflight,
            get_pr_fn=_get_pr_budget,
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: locked_net_calls.append("merge"),
            cycle_deadline=105.0,
            clock_fn=lambda: now_box["t"],
        )
        self.assertEqual(res_exhausted.status, "skipped")
        self.assertFalse(res_exhausted.merged)
        self.assertEqual(locked_net_calls, [])

    def test_locked_secondary_comments_refresh_blocks_toctou_drift_during_lock_wait(self) -> None:
        pr = _make_ready_pr(3735)
        valid_comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        cases: list[tuple[str, Any, str]] = [
            (
                "changes_requested_added_during_lock_wait",
                [
                    _valid_v2_review_evidence_comment(),
                    _valid_owner_gate_receipt_comment(run=1, status="passed"),
                    _valid_owner_gate_receipt_comment(run=2, status="changes_requested", created_at="2026-12-14T01:09:00Z"),
                ],
                "refused",
            ),
            (
                "review_evidence_deleted_during_lock_wait",
                [_valid_owner_gate_receipt_comment(run=1, status="passed")],
                "refused",
            ),
            ("locked_comments_timeout", TimeoutError("locked comments probe timed out"), "transient_error"),
            ("locked_comments_error", RuntimeError("locked comments probe 500"), "error"),
        ]
        for name, second_outcome, expected_status in cases:
            merge_calls: list[Any] = []
            c_count = {"n": 0}

            def _get_comments(_r: str, _n: int, out: Any = second_outcome, cnt: dict[str, int] = c_count) -> list[dict[str, Any]]:
                cnt["n"] += 1
                if cnt["n"] == 1:
                    return list(valid_comments)
                if isinstance(out, Exception):
                    raise out
                return list(out)

            with self.subTest(case=name), contextlib.redirect_stderr(io.StringIO()):
                res = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    pr,
                    comments=valid_comments,
                    active_release_branch=BRANCH,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_ok_session_verifier,
                    get_pr_fn=lambda _r, _n: dict(pr),
                    get_comments_fn=_get_comments,
                    get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                )
            self.assertEqual(c_count["n"], 2, f"case={name} must re-fetch comments inside write_lock")
            self.assertEqual(res.status, expected_status, f"case={name} got {res}")
            self.assertFalse(res.merged)
            self.assertEqual(merge_calls, [], f"case={name} must NEVER call run_merge_fn")

    def test_default_get_comments_fn_fail_closed_and_malformed_comment_items_rejected(self) -> None:
        pr = _make_ready_pr(3740)
        stale_passed = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        live_rejected = [
            _valid_v2_review_evidence_comment(),
            _valid_owner_gate_receipt_comment(run=1, status="passed"),
            _valid_owner_gate_receipt_comment(run=2, status="changes_requested", created_at="2026-12-14T01:10:00Z"),
        ]
        merge_calls: list[Any] = []

        # 1) Omitting get_comments_fn must use _default_get_pr_comments (NOT fall back to stale comments)
        self.assertIs(inspect.signature(auto_merge.maybe_auto_squash_merge).parameters["get_comments_fn"].default, auto_merge._default_get_pr_comments)
        self.assertIs(inspect.signature(auto_merge.apply_auto_squash_merge_for_action).parameters["get_comments_fn"].default, auto_merge._default_get_pr_comments)
        with (
            mock.patch(
                "subprocess.run",
                return_value=subprocess.CompletedProcess(["gh"], 0, stdout=json.dumps([live_rejected]), stderr=""),
            ) as mock_subproc,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            res_default = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=stale_passed,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        mock_subproc.assert_called_once()
        self.assertIn(f"repos/{REPO}/issues/3740/comments?per_page=100", mock_subproc.call_args.args[0])
        self.assertEqual(res_default.status, "refused")
        self.assertEqual(merge_calls, [])

        # 2) Explicit get_comments_fn=None fails closed
        with contextlib.redirect_stderr(io.StringIO()):
            res_none = auto_merge.maybe_auto_squash_merge(
                REPO,
                pr,
                comments=stale_passed,
                active_release_branch=BRANCH,
                trusted_logins=TRUSTED,
                required_checks=REQUIRED_CHECKS,
                env={},
                session_verifier=_ok_session_verifier,
                get_pr_fn=lambda _r, _n: dict(pr),
                get_comments_fn=None,  # type: ignore[arg-type]
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            )
        self.assertEqual(res_none.status, "refused")

        # 3) Malformed comments payloads (str, bytes, non-sequence, non-Mapping elements) fail closed without raising
        malformed_payloads: list[tuple[str, Any]] = [
            ("str_payload", "not a list"),
            ("bytes_payload", b"not a list"),
            ("int_payload", 12345),
            ("mixed_non_mapping_str", [_valid_v2_review_evidence_comment(), "corrupt-item"]),
            ("contains_none", [None]),
        ]
        for label, bad_payload in malformed_payloads:
            with self.subTest(payload=label), contextlib.redirect_stderr(io.StringIO()):
                res_bad = auto_merge.maybe_auto_squash_merge(
                    REPO,
                    pr,
                    comments=stale_passed,
                    active_release_branch=BRANCH,
                    trusted_logins=TRUSTED,
                    required_checks=REQUIRED_CHECKS,
                    env={},
                    session_verifier=_ok_session_verifier,
                    get_pr_fn=lambda _r, _n: dict(pr),
                    get_comments_fn=lambda _r, _n, p=bad_payload: p,
                    get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                    get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                )
            self.assertEqual(res_bad.status, "refused", f"payload={label} got {res_bad}")
            self.assertFalse(res_bad.merged)
        self.assertEqual(merge_calls, [])

    def test_locked_secondary_refresh_abort_and_deadline_release_auto_merge_reserved_slot(self) -> None:
        pr1 = _make_ready_pr(3751)
        pr2 = _make_ready_pr(3752)
        valid_comments = [_valid_v2_review_evidence_comment(), _valid_owner_gate_receipt_comment()]
        merge_calls: list[int] = []

        # 1) Direct test: abort_event set during locked secondary comments refresh aborts before run_merge_fn
        abort_ev = threading.Event()
        c_calls = {"n": 0}

        def _comments_trigger_abort(_r: str, _n: int) -> list[dict[str, Any]]:
            c_calls["n"] += 1
            if c_calls["n"] == 2:
                abort_ev.set()
            return list(valid_comments)

        res_aborted = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr1,
            comments=valid_comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(pr1),
            get_comments_fn=_comments_trigger_abort,
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: merge_calls.append(3751),
            abort_event=abort_ev,
        )
        self.assertEqual(res_aborted.status, "aborted")
        self.assertEqual(c_calls["n"], 2)
        self.assertEqual(merge_calls, [])

        # 2) Direct test: cycle_deadline exhausted right after locked comments refresh returns skipped before merge
        clk = {"t": 10.0}
        c_calls2 = {"n": 0}

        def _comments_exhaust_deadline(_r: str, _n: int) -> list[dict[str, Any]]:
            c_calls2["n"] += 1
            if c_calls2["n"] == 2:
                clk["t"] = 20.0
            return list(valid_comments)

        res_skipped = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr1,
            comments=valid_comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            env={},
            session_verifier=_ok_session_verifier,
            get_pr_fn=lambda _r, _n: dict(pr1),
            get_comments_fn=_comments_exhaust_deadline,
            get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=lambda cmd, **_kw: merge_calls.append(3751),
            cycle_deadline=20.0,
            clock_fn=lambda: clk["t"],
        )
        self.assertEqual(res_skipped.status, "skipped")
        self.assertEqual(c_calls2["n"], 2)
        self.assertEqual(merge_calls, [])

        # 3) End-to-end slot reclamation: max_auto_merges_per_cycle=1; PR1 fails locked comments refresh -> slot released -> PR2 merges
        comments_calls_e2e: dict[int, int] = {3751: 0, 3752: 0}
        merged_prs: list[int] = []

        def _e2e_comments(_r: str, num: int) -> list[dict[str, Any]]:
            comments_calls_e2e[num] += 1
            if num == 3751 and comments_calls_e2e[num] == 3:
                raise TimeoutError("locked comments probe timed out for PR1")
            return list(valid_comments)

        def _e2e_merge_wrapper(repo: str, p: dict[str, Any], **kw: Any) -> auto_merge.AutoMergeResult:
            return auto_merge.maybe_auto_squash_merge(
                repo,
                p,
                required_checks=REQUIRED_CHECKS,
                env={},
                get_pr_fn=lambda _r, n: dict(pr1 if n == 3751 else pr2),
                get_check_runs_fn=lambda _r, _sha: _green_check_runs(),
                get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
                run_merge_fn=lambda cmd, **_k: (
                    merged_prs.append(int(p["number"])),
                    subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr=""),
                )[1],
                **kw,
            )

        with contextlib.redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                REPO,
                active_release_branch=BRANCH,
                trusted_logins=list(TRUSTED),
                max_concurrent_prs=1,
                max_auto_merges_per_cycle=1,
                list_prs_fn=lambda _r, _b: [pr1, pr2],
                get_comments_fn=_e2e_comments,
                rerun_pr_gate_fn=lambda *_a, **_k: 0,
                auto_squash_merge=True,
                session_verifier=_ok_session_verifier,
                auto_merge_fn=_e2e_merge_wrapper,
            )
        self.assertEqual(
            [(a.pr_number, a.action, a.status) for a in actions],
            [(3751, "already_passed", "passed"), (3752, "auto_merged", "merged")],
        )
        self.assertEqual(merged_prs, [3752])


if __name__ == "__main__":
    unittest.main()
