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
        act = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(101, head_sha=SHA_A),
            comments=[], trusted_logins=frozenset({"oahcom"}),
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
        act_after = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_D),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_k: 0,
        )
        self.assertEqual(act_after.action, "already_bypassed")
        self.assertEqual(len(posted), 1)
        self.assertEqual(ai_calls, [])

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

        actions = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            trusted_logins=["oahcom"],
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

    def test_scan_per_cycle_cap_stops_after_dispatched_limit_and_logs(self) -> None:
        prs = [_make_pr(n, head_sha=SHA_A) for n in (501, 502, 503, 504)]
        dispatched_prs: list[int] = []
        comment_fetches: list[int] = []
        stderr_buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(gate.MAX_PRS_PER_CYCLE_ENV, None)
            with mock.patch("sys.stderr", stderr_buf):
                actions = gate.scan_release_prs_for_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    active_release_branch="release/2026-12-13",
                    trusted_logins=["oahcom"],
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
        actions = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            trusted_logins=["oahcom"],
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
        gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-14",
            trusted_logins=["oahcom"],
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

        with mock.patch("sys.stderr", stderr_buf):
            actions = gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-13",
                trusted_logins=["oahcom"],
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
        actions = gate.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            trusted_logins=["oahcom"],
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

if __name__ == "__main__":
    unittest.main()
