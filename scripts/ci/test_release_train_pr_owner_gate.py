#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_pr_owner_gate.py and governance hooks."""
from __future__ import annotations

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

            # Cycle 1 (Run 1): run_owner_review_fn raises -> recorded before dispatch.
            act1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(401, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), (_ for _ in ()).throw(RuntimeError("timeout")))[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act1.action, "error")
            self.assertEqual(len(ai_calls), 1)

            # Cycle 2 (Run 1): still 0 receipts on GitHub -> MUST NOT dispatch AI again!
            act2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(401, head_sha=SHA_A),
                comments=[], trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(2), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
            )
            self.assertEqual(act2.action, "attempt_already_recorded")
            self.assertEqual(len(ai_calls), 1)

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
            self.assertEqual(len(ai_calls), 2)

            # Cycle 4 (Run 2): next cycle sees persisted attempt -> 0 AI calls!
            act4 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture", pr_run2,
                comments=comments_run2, trusted_logins=frozenset({"oahcom"}), attempt_state_path=state_path,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(4), gate.OwnerReviewOutcome("passed"))[1],
                post_comment_fn=lambda *_a: None,
                remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
            )
            self.assertEqual(act4.action, "attempt_already_recorded")
            self.assertEqual(len(ai_calls), 2)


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
        for bad_val in ("0", "-3", "abc", "1.5"):
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, {gate.MAX_PRS_PER_CYCLE_ENV: bad_val}, clear=False), \
                 mock.patch("sys.stderr", stderr_buf):
                self.assertEqual(gate.resolve_max_prs_per_cycle(), 2)
            self.assertIn("WARNING", stderr_buf.getvalue())

        with mock.patch.dict(os.environ, {gate.MAX_PRS_PER_CYCLE_ENV: "4"}, clear=False):
            self.assertEqual(gate.resolve_max_prs_per_cycle(), 4)

        captured: dict[str, Any] = {}
        turbo_helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture",
            cst_date="2026-12-13",
            repo_dir="/tmp",
            max_prs_per_cycle=3,
            main_sync_fn=lambda **_k: type("R", (), {"action": "in_sync", "pr_number": None})(),
            owner_gate_fn=lambda **kw: (captured.update(kw), [])[1],
        )
        self.assertEqual(captured.get("max_prs_per_cycle"), 3)

if __name__ == "__main__":
    unittest.main()
