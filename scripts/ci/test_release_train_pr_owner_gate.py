#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_pr_owner_gate.py and governance hooks."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import _release_train_git_auth as git_auth
from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import pr_preflight_cli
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


def _comment(body: str, *, login: str = "oahcom", assoc: str = "OWNER") -> dict[str, Any]:
    return {"body": body, "author": {"login": login}, "authorAssociation": assoc, "createdAt": "2026-12-13T10:00:00Z"}


class TestOwnerGateEligibilityAndReceipts(unittest.TestCase):
    def test_eligibility_filters_draft_invalid_date_and_only_trusted_sync_pr(self) -> None:
        trusted = frozenset({"oahcom"})
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(), active_release_branch="release/2026-12-13", trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(is_draft=True), trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="main"), trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="hotfix/2026-12-13"), trusted_logins=trusted))
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(base="release/2026-02-30"), trusted_logins=trusted))
        # Trusted same-repo sync PR with valid date is skipped.
        self.assertFalse(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13", author="oahcom"), trusted_logins=trusted))
        # Untrusted author OR fork PR cannot spoof sync/main-to-release-* exemption.
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13", author="dev-user"), trusted_logins=trusted))
        self.assertTrue(gate.is_eligible_release_pr(_make_pr(head="sync/main-to-release-2026-12-13", author="oahcom", is_cross_repo=True), trusted_logins=trusted))

    def test_receipt_parsing_strict_trusted_login_and_markdown_stripping(self) -> None:
        trusted = gate._resolve_trusted_logins(["oahcom"])
        r1 = gate.format_owner_gate_receipt(1, SHA_A, "passed")
        r2 = gate.format_owner_gate_receipt(2, SHA_B, "auto_bypassed")
        comments = [
            # MEMBER/COLLABORATOR NOT in trusted_logins must be ignored!
            _comment(r1, login="some-member", assoc="MEMBER"),
            _comment(r1, login="some-collab", assoc="COLLABORATOR"),
            # Fenced code block and blockquote receipts must be ignored!
            _comment(f"```md\n{r1}\n```\n> {r1}", login="oahcom", assoc="OWNER"),
            # Inline text on same line as receipt must be ignored!
            _comment(f"prefix {r1}", login="oahcom", assoc="OWNER"),
            # Standalone line by trusted login is accepted.
            _comment(f"{r2}\nDetails", login="oahcom", assoc="OWNER"),
        ]
        parsed = gate.parse_trusted_receipts(comments, trusted_logins=trusted)
        self.assertEqual(len(parsed), 1)
        self.assertEqual((parsed[0].run, parsed[0].head, parsed[0].status), (2, SHA_B, "auto_bypassed"))


class TestOwnerGateStateMachineAndContracts(unittest.TestCase):
    def test_run1_passed_reruns_pr_gate_and_isolates_rerun_exception(self) -> None:
        posted: list[tuple[int, str]] = []

        def _boom_rerun(_r: str, _h: str) -> int:
            raise RuntimeError("gh run rerun transient failure")

        act = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(101, head_sha=SHA_A),
            comments=[],
            trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "All Owners approved"),
            post_comment_fn=lambda _r, n, b: posted.append((n, b)),
            rerun_pr_gate_fn=_boom_rerun,
            remove_retry_label_fn=lambda _r, _n: None,
        )
        # Rerun exception must NOT downgrade a posted receipt to action="error".
        self.assertEqual(act.action, "reviewed_run1")
        self.assertEqual(act.status, "passed")
        self.assertEqual(len(posted), 1)

    def test_already_passed_triggers_compensation_rerun_if_pr_gate_failed(self) -> None:
        reruns: list[str] = []
        comments = [_comment(gate.format_owner_gate_receipt(1, SHA_A, "passed"))]
        act = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            _make_pr(105, head_sha=SHA_A),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
        )
        self.assertEqual(act.action, "already_passed")
        self.assertEqual(reruns, [SHA_A])

    def test_default_rerun_failed_pr_gate_uses_pr_gate_yml_and_checks_latest_run(self) -> None:
        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if cmd[:3] == ["gh", "run", "list"]:
                payload = [
                    {"databaseId": 100, "conclusion": "failure", "status": "completed", "createdAt": "2026-12-13T10:00:00Z"},
                    {"databaseId": 200, "conclusion": "failure", "status": "completed", "createdAt": "2026-12-13T11:00:00Z"},
                ]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("subprocess.run", side_effect=_fake_run):
            count = gate._default_rerun_failed_pr_gate("oahcom/AiMemoryBrainArchitecture", SHA_A)
        self.assertEqual(count, 1)
        self.assertIn("pr-gate.yml", calls[0])
        self.assertEqual(calls[1], ["gh", "run", "rerun", "200", "--repo", "oahcom/AiMemoryBrainArchitecture", "--failed"])

    def test_run1_changes_requested_never_auto_reruns_and_run2_explicit_retry(self) -> None:
        ai_calls: list[int] = []
        comments = [
            _comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested")),
            # Quoted /owner-review in blockquote must NOT trigger retry!
            _comment("> /owner-review", login="dev-user", assoc="NONE"),
        ]
        act_wait = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(102, head_sha=SHA_B),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda *_a: None, rerun_pr_gate_fn=lambda *_a: 0, remove_retry_label_fn=lambda *_a: None,
        )
        self.assertEqual(act_wait.action, "awaiting_explicit_retry")
        self.assertEqual(ai_calls, [])

        # Real /owner-review comment triggers Run 2.
        comments.append(_comment("/owner-review", login="dev-user", assoc="NONE"))
        posted: list[str] = []
        removed: list[int] = []
        act_r2 = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(102, head_sha=SHA_B),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a: 1,
            remove_retry_label_fn=lambda _r, n: removed.append(n),
        )
        self.assertEqual(act_r2.action, "reviewed_run2")
        self.assertEqual(removed, [102])
        self.assertIn(gate.format_owner_gate_receipt(2, SHA_B, "passed"), posted[0])

    def test_cap_reached_same_head_waits_and_auto_bypassed_never_spams_on_new_push(self) -> None:
        ai_calls: list[int] = []
        posted: list[str] = []
        reruns: list[str] = []
        comments = [
            _comment(gate.format_owner_gate_receipt(1, SHA_A, "changes_requested")),
            _comment(gate.format_owner_gate_receipt(2, SHA_B, "changes_requested")),
            _comment("/owner-review", login="dev-user", assoc="NONE"),
        ]
        # Same head SHA_B after Run 2 changes_requested -> MUST wait for new commit (never auto_bypassed!).
        act_same = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_B),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
        )
        self.assertEqual(act_same.action, "waiting_for_new_commit")
        self.assertEqual(posted, [])
        self.assertEqual(ai_calls, [])

        # New head SHA_C -> auto_bypassed with 0 AI calls + PR Gate rerun.
        act_new = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_C),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
        )
        self.assertEqual(act_new.action, "auto_bypassed")
        self.assertEqual(len(posted), 1)
        self.assertEqual(reruns, [SHA_C])

        # Subsequent push to SHA_D after auto_bypassed -> NEVER spam duplicate comments, only compensation rerun!
        comments.append(_comment(posted[0]))
        act_after = gate.evaluate_pr_owner_gate(
            "oahcom/AiMemoryBrainArchitecture", _make_pr(104, head_sha=SHA_D),
            comments=comments, trusted_logins=frozenset({"oahcom"}),
            run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed"))[1],
            post_comment_fn=lambda _r, _n, b: posted.append(b),
            rerun_pr_gate_fn=lambda _r, h: (reruns.append(h), 1)[1],
        )
        self.assertEqual(act_after.action, "already_bypassed")
        self.assertEqual(len(posted), 1)
        self.assertEqual(reruns, [SHA_C, SHA_D])
        self.assertEqual(ai_calls, [])

    def test_default_run_owner_review_passes_real_repo_root_and_origin_main_sha(self) -> None:
        captured: dict[str, Any] = {}

        def _fake_subproc(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["git", "fetch"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return subprocess.CompletedProcess(cmd, 0, f"{MAIN_SHA}\n", "")
            if cmd[:3] == ["gh", "pr", "view"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"files": [{"path": "docs/a.md"}]}), "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def _fake_plan(**kw: Any) -> dict[str, Any]:
            captured["repo_root"] = kw["repo_root"]
            return {"base_sha": BASE_SHA, "head_sha": SHA_A, "chief_owner": "A", "prompts": {"owner_A": {"owner": "A", "prompt": "p"}}}

        def _fake_dispatch(plan: dict[str, Any], *, eval_cmd: str, expected_main_sha: str | None = None, **_kw: Any) -> dict[str, Any]:
            captured["expected_main_sha"] = expected_main_sha
            return {"owner_A": {"returncode": 0, "validation_ok": True, "verdict": "APPROVE", "summary": "ok"}}

        target_repo = Path("/tmp/fake-aimba-repo")
        with mock.patch("subprocess.run", side_effect=_fake_subproc), \
             mock.patch.object(pr_preflight_cli, "build_preflight_plan", side_effect=_fake_plan), \
             mock.patch.object(pr_preflight_cli, "dispatch_preflight_prompts", side_effect=_fake_dispatch):
            out = gate._default_run_owner_review(
                "oahcom/AiMemoryBrainArchitecture", _make_pr(301, head_sha=SHA_A),
                eval_cmd="echo ok", repo_root=target_repo,
            )
        self.assertEqual(out.status, "passed")
        self.assertEqual(captured["repo_root"], target_repo)
        self.assertEqual(captured["expected_main_sha"], MAIN_SHA)
        self.assertNotEqual(captured["expected_main_sha"], BASE_SHA)

    def test_main_sync_blocked_stops_turbo_promotion_and_git_auth_env(self) -> None:
        env = git_auth.build_github_git_env({"GH_TOKEN": "ghp_secret_test_value"})
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(env["GIT_CONFIG_COUNT"], "1")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "http.https://github.com/.extraheader")
        self.assertTrue(env["GIT_CONFIG_VALUE_0"].startswith("AUTHORIZATION: basic "))

        # main_sync_blocked=True in pre-cycle hooks MUST block TurboSupervisor.run_once() promotion.
        cycle_called: list[int] = []
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=["true"],
            lock_file="/tmp/nonexistent-turbo-test.lock",
            fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                cst_date=d, main_sha=SHA_A, today_branch=f"release/{d}", today_branch_sha=SHA_A, eligible_prs=(1,),
            ),
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            run_cycle_fn=lambda _cmd, _d: (cycle_called.append(1), (0, '{"status":"idle"}', ""))[1],
            pre_cycle_hooks_fn=lambda _d: {"main_sync": {"action": "conflict_file_too_large"}, "main_sync_blocked": True},
        )
        action, _ = sup.run_once()
        self.assertEqual(action, "wait_blocked:main_sync_blocked")
        self.assertEqual(cycle_called, [])

        # Verify run_pre_cycle_governance_hooks propagates main_sync_blocked=True on error & runs Module A.
        res = turbo_helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture",
            cst_date="2026-12-13",
            repo_dir="/tmp/fake-aimba",
            main_sync_fn=lambda **_k: (_ for _ in ()).throw(RuntimeError("sync boom")),
            owner_gate_fn=lambda **kw: [gate.PRGateAction(pr_number=1, head_sha=SHA_A, action=f"root={kw['repo_root']}")],
        )
        self.assertTrue(res["main_sync_blocked"])
        self.assertEqual(res["owner_gate"][0]["action"], "root=/tmp/fake-aimba")


if __name__ == "__main__":
    unittest.main()
