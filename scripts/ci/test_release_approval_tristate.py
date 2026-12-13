#!/usr/bin/env python3
"""Unit tests for mandatory tri-state verdict semantics (APPROVE / REJECT / UNKNOWN-as-bug)."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import _release_approval_verdict as rav
from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import pr_preflight_cli
from scripts.ci import release_approval as ra
from scripts.ci import release_train_owner_dispatch as owner_dispatch
from scripts.ci import release_train_owner_gate as owner_gate
from scripts.ci import release_train_owner_rejection as owner_rejection
from scripts.ci import release_train_pr_owner_gate as gate
from scripts.ci import release_train_status as rts

SHA_HEAD = "a" * 40
SHA_BASE = "1" * 40
SHA_MAIN = "9" * 40
SID_1 = "11111111-1111-4111-8111-111111111111"
SID_2 = "22222222-2222-4222-8222-222222222222"


def _block(
    *,
    owner: str = "J",
    sha: str = SHA_HEAD,
    session_id: str = SID_1,
    verdict: str = "APPROVE",
    rejected_prs: str = "none",
    summary: str = "Verified domain invariants and regression test coverage across touched files.",
    extra_lines: str = "",
) -> str:
    return (
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rejected_prs}\n"
        f"summary: {summary}\n"
        f"{extra_lines}"
    )


def _make_pr(number: int = 4182, head_sha: str = SHA_HEAD) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"PR #{number}",
        "baseRefName": "release/2026-12-14",
        "baseRefOid": SHA_BASE,
        "headRefName": f"feat/pr-{number}",
        "headRefOid": head_sha,
        "isDraft": False,
        "isCrossRepository": False,
        "author": {"login": "dev-user"},
        "labels": [],
    }


class TestTriStateApprovalParser(unittest.TestCase):
    def test_classify_verdict_tri_state_contract(self) -> None:
        self.assertEqual(ra.classify_verdict("APPROVE"), ("APPROVE", "approved", False))
        self.assertEqual(ra.classify_verdict(" approve "), ("APPROVE", "approved", False))
        self.assertEqual(ra.classify_verdict("REJECT"), ("REJECT", "business_reject", False))
        self.assertEqual(ra.classify_verdict("reject"), ("REJECT", "business_reject", False))
        for raw in ("UNKNOWN", "", None, "LGTM", "CHANGES_REQUESTED", "PENDING"):
            with self.subTest(raw=raw):
                self.assertEqual(ra.classify_verdict(raw), ("UNKNOWN", "bug", True))

    def test_parse_owner_approval_tristate_approve_and_business_reject(self) -> None:
        ap, r_ok = ra.parse_owner_approval_tristate(
            _block(owner="J", verdict="APPROVE", rejected_prs="none"),
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(r_ok, "OK")
        self.assertEqual(ap.verdict, "APPROVE")
        self.assertEqual(ap.verdict_classification, "approved")
        self.assertFalse(ap.is_bug)
        self.assertEqual(ap.bug_code, "")

        rej, r_rej = ra.parse_owner_approval_tristate(
            _block(
                owner="K",
                session_id=SID_2,
                verdict="REJECT",
                rejected_prs="4182",
                summary="PR #4182 drops fail-closed guard in release_approval.py.",
            ),
            expected_owner="K",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_2,
            require_expected_session_id=True,
        )
        self.assertEqual(r_rej, "OK")
        self.assertEqual(rej.verdict, "REJECT")
        self.assertEqual(rej.verdict_classification, "business_reject")
        self.assertFalse(rej.is_bug)
        self.assertEqual(rej.bug_code, "")
        self.assertEqual(rej.rejected_prs, (4182,))

    def test_parse_owner_approval_tristate_unknown_bug_classifications(self) -> None:
        cases = [
            (
                "missing_block",
                "J",
                "Owner J reviewed PR #4182 and everything looks reasonable, no block emitted.",
                "missing_approval_block",
            ),
            (
                "invalid_verdict_token",
                "K",
                _block(owner="K", verdict="MAYBE", rejected_prs="none"),
                "invalid_verdict_token",
            ),
            (
                "explicit_unknown_token_is_bug",
                "K",
                _block(owner="K", verdict="UNKNOWN", rejected_prs="none"),
                "invalid_verdict_token",
            ),
            (
                "unknown_field_malformed",
                "J",
                _block(owner="J", extra_lines="extra_bogus: true\n"),
                "malformed_approval_block",
            ),
            (
                "duplicate_field_malformed",
                "J",
                _block(owner="J", extra_lines="verdict: APPROVE\n"),
                "malformed_approval_block",
            ),
            (
                "conflicting_blocks",
                "J",
                _block(owner="J", verdict="REJECT", rejected_prs="4182", summary="Defect in PR #4182.")
                + "\n"
                + _block(owner="J", verdict="APPROVE", rejected_prs="none"),
                "conflicting_verdict_declaration",
            ),
            (
                "sha_mismatch_binding",
                "J",
                _block(owner="J", sha="b" * 40),
                "binding_protocol_error",
            ),
        ]
        for label, owner_id, text, expected_code in cases:
            with self.subTest(case=label):
                legacy_parsed, legacy_reason = ra.parse_owner_approval(
                    text,
                    expected_owner=owner_id,
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertIsNone(legacy_parsed)
                self.assertTrue(legacy_reason)

                tri, reason = ra.parse_owner_approval_tristate(
                    text,
                    expected_owner=owner_id,
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri.verdict, "UNKNOWN")
                self.assertEqual(tri.verdict_classification, "bug")
                self.assertTrue(tri.is_bug)
                self.assertEqual(tri.bug_code, expected_code)
                self.assertEqual(tri.owner, owner_id)
                self.assertEqual(tri.session_id, SID_1)
                self.assertEqual(tri.summary, reason)

    def test_verify_all_owner_approvals_distinguishes_unknown_bug_from_business_reject(self) -> None:
        # 1. Pure APPROVE
        ok = ra.verify_all_owner_approvals(
            ["J"],
            "A",
            [
                ra.OwnerApproval("J", SHA_HEAD, SID_1, "APPROVE", (), "Verified J scope."),
                ra.OwnerApproval("A", SHA_HEAD, SID_2, "APPROVE", (), "Verified Chief A scope."),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertTrue(ok.approved)
        self.assertEqual(ok.verdict, "APPROVE")
        self.assertEqual(ok.verdict_classification, "approved")
        self.assertFalse(ok.is_bug)
        self.assertEqual(ok.unknown_owners, ())

        # 2. Pure business REJECT
        rej = ra.verify_all_owner_approvals(
            ["J"],
            "A",
            [
                ra.OwnerApproval("J", SHA_HEAD, SID_1, "REJECT", (4182,), "PR #4182 breaks contract."),
                ra.OwnerApproval("A", SHA_HEAD, SID_2, "APPROVE", (), "Verified Chief A scope."),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(rej.approved)
        self.assertEqual(rej.verdict, "REJECT")
        self.assertEqual(rej.verdict_classification, "business_reject")
        self.assertFalse(rej.is_bug)
        self.assertEqual(rej.rejected_owners, ("J",))
        self.assertEqual(rej.unknown_owners, ())
        self.assertEqual(rej.rejected_prs, (4182,))

        # 3. UNKNOWN is classified as a Bug (fail-closed) and NOT conflated into rejected_owners
        unk_item, _ = ra.parse_owner_approval_tristate(
            "Prose without AIMBA_RELEASE_APPROVAL block",
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        bug_dec = ra.verify_all_owner_approvals(
            ["J"],
            "A",
            [
                unk_item,
                ra.OwnerApproval("A", SHA_HEAD, SID_2, "APPROVE", (), "Verified Chief A scope."),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(bug_dec.approved)
        self.assertEqual(bug_dec.verdict, "UNKNOWN")
        self.assertEqual(bug_dec.verdict_classification, "bug")
        self.assertTrue(bug_dec.is_bug)
        self.assertEqual(bug_dec.unknown_owners, ("J",))
        self.assertEqual(bug_dec.rejected_owners, ())
        self.assertIn("BUG", bug_dec.reason)
        self.assertEqual(len(bug_dec.bug_diagnostics), 1)
        self.assertEqual(bug_dec.bug_diagnostics[0]["bug_code"], "missing_approval_block")
        self.assertEqual(bug_dec.bug_diagnostics[0]["owner"], "J")


class TestPreflightAndOwnerGateTriState(unittest.TestCase):
    def test_preflight_validate_owner_dispatch_tri_state(self) -> None:
        entry = {"owner": "J", "is_chief_owner": False}
        res_missing = pr_preflight_cli._validate_owner_dispatch(
            entry=entry,
            prompt_text="Review prompt",
            head_sha=SHA_HEAD,
            chief_owner="A",
            returncode=0,
            stdout="Looks fine to me, forgot the approval block.",
            session_id=SID_1,
        )
        self.assertFalse(res_missing["validation_ok"])
        self.assertEqual(res_missing["verdict"], "UNKNOWN")
        self.assertEqual(res_missing["verdict_classification"], "bug")
        self.assertTrue(res_missing["is_bug"])
        self.assertEqual(res_missing["bug_code"], "missing_approval_block")

        res_exit = pr_preflight_cli._validate_owner_dispatch(
            entry=entry,
            prompt_text="Review prompt",
            head_sha=SHA_HEAD,
            chief_owner="A",
            returncode=2,
            stdout="",
            session_id=SID_1,
        )
        self.assertEqual(res_exit["verdict"], "UNKNOWN")
        self.assertTrue(res_exit["is_bug"])
        self.assertEqual(res_exit["bug_code"], "dispatch_protocol_error")

        res_rej = pr_preflight_cli._validate_owner_dispatch(
            entry=entry,
            prompt_text="Review prompt",
            head_sha=SHA_HEAD,
            chief_owner="A",
            returncode=0,
            stdout=_block(owner="J", verdict="REJECT", rejected_prs="4182", summary="Real defect in PR #4182."),
            session_id=SID_1,
        )
        self.assertTrue(res_rej["validation_ok"])
        self.assertEqual(res_rej["verdict"], "REJECT")
        self.assertEqual(res_rej["verdict_classification"], "business_reject")
        self.assertFalse(res_rej["is_bug"])

        res_ok = pr_preflight_cli._validate_owner_dispatch(
            entry=entry,
            prompt_text="Review prompt",
            head_sha=SHA_HEAD,
            chief_owner="A",
            returncode=0,
            stdout=_block(owner="J", verdict="APPROVE", rejected_prs="none"),
            session_id=SID_1,
        )
        self.assertTrue(res_ok["validation_ok"])
        self.assertEqual(res_ok["verdict"], "APPROVE")
        self.assertEqual(res_ok["verdict_classification"], "approved")
        self.assertFalse(res_ok["is_bug"])

    def _run_default_review_with_dispatch(
        self,
        pr_number: int,
        dispatch_results: dict[str, dict[str, Any]],
    ) -> gate.OwnerReviewOutcome:
        def _fake_subproc(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return subprocess.CompletedProcess(cmd, 0, f"{SHA_MAIN}\n", "")
            if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                return subprocess.CompletedProcess(cmd, 0, json.dumps([[{"filename": "scripts/ci/release_approval.py"}]]), "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            with (
                mock.patch("subprocess.run", side_effect=_fake_subproc),
                mock.patch.object(
                    pr_preflight_cli,
                    "build_preflight_plan",
                    return_value={
                        "base_sha": SHA_BASE,
                        "head_sha": SHA_HEAD,
                        "chief_owner": "A",
                        "prompts": {"owner_J": {"owner": "J", "prompt": "p"}},
                    },
                ),
                mock.patch.object(
                    pr_preflight_cli,
                    "dispatch_preflight_prompts",
                    return_value=dispatch_results,
                ),
            ):
                return gate._default_run_owner_review(
                    "oahcom/AiMemoryBrainArchitecture",
                    _make_pr(pr_number),
                    eval_cmd="echo ok",
                    repo_root=repo_dir,
                )

    def test_default_run_owner_review_surfaces_unknown_as_protocol_bug_not_changes_requested(self) -> None:
        # Missing AIMBA_RELEASE_APPROVAL block (PR #4182 Owner J scenario) -> OwnerReviewProtocolBugError
        with self.assertRaises(gate.OwnerReviewProtocolBugError) as ctx:
            self._run_default_review_with_dispatch(
                4182,
                {
                    "owner_J": {
                        "returncode": 0,
                        "validation_ok": False,
                        "validation_reason": "Owner J: missing authoritative AIMBA_RELEASE_APPROVAL block",
                        "verdict": "UNKNOWN",
                        "verdict_classification": "bug",
                        "is_bug": True,
                        "bug_code": "missing_approval_block",
                        "verified_conversation_id": SID_1,
                    }
                },
            )
        exc = ctx.exception
        self.assertEqual(exc.verdict, "UNKNOWN")
        self.assertEqual(exc.verdict_classification, "bug")
        self.assertTrue(exc.is_bug)
        self.assertEqual(exc.bug_code, "missing_approval_block")
        self.assertEqual(exc.bug_diagnostics[0]["owner"], "J")
        self.assertEqual(exc.bug_diagnostics[0]["pr_number"], 4182)
        self.assertEqual(exc.bug_diagnostics[0]["session_id"], SID_1)

        # Invalid verdict token even if validation_ok were forged True (PR #4123 Owner K scenario) -> still Bug!
        with self.assertRaises(gate.OwnerReviewProtocolBugError) as ctx_k:
            self._run_default_review_with_dispatch(
                4123,
                {
                    "owner_K": {
                        "returncode": 0,
                        "validation_ok": True,
                        "verdict": "UNKNOWN",
                        "validation_reason": "Owner K: invalid verdict 'UNKNOWN'",
                        "verified_conversation_id": SID_2,
                    }
                },
            )
        self.assertEqual(ctx_k.exception.bug_code, "invalid_verdict_token")
        self.assertEqual(ctx_k.exception.bug_diagnostics[0]["owner"], "K")

        # Explicit business REJECT -> changes_requested (NOT a bug)
        out_rej = self._run_default_review_with_dispatch(
            4182,
            {
                "owner_J": {
                    "returncode": 0,
                    "validation_ok": True,
                    "verdict": "REJECT",
                    "verdict_classification": "business_reject",
                    "is_bug": False,
                    "summary": "Missing unit test for edge case.",
                    "verified_conversation_id": SID_1,
                }
            },
        )
        self.assertEqual(out_rej.status, "changes_requested")
        self.assertEqual(out_rej.verdict, "REJECT")
        self.assertEqual(out_rej.verdict_classification, "business_reject")
        self.assertFalse(out_rej.is_bug)

    def test_evaluate_pr_owner_gate_protocol_bug_is_fail_closed_and_distinct_from_reject(self) -> None:
        posted: list[str] = []
        stderr_buf = io.StringIO()

        def _raise_bug(*_a: Any, **_k: Any) -> gate.OwnerReviewOutcome:
            diag = ra.build_unknown_bug_diagnostic(
                owner="J",
                pr_number=4182,
                session_id=SID_1,
                release_sha=SHA_HEAD,
                phase="pr_owner_gate_dispatch",
                reason="Owner J: missing authoritative AIMBA_RELEASE_APPROVAL block",
                bug_code="missing_approval_block",
            )
            raise gate.OwnerReviewProtocolBugError(
                "PR #4182 owner review protocol BUG (verdict=UNKNOWN): J[missing_approval_block]",
                pr_number=4182,
                bug_diagnostics=(diag,),
                bug_code="missing_approval_block",
            )

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            with redirect_stderr(stderr_buf):
                act = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    _make_pr(4182),
                    comments=[],
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=_raise_bug,
                    post_comment_fn=lambda _r, _n, body: posted.append(body),
                )
        self.assertEqual(act.action, "protocol_bug")
        self.assertEqual(act.status, "unknown_bug")
        self.assertEqual(act.verdict, "UNKNOWN")
        self.assertEqual(act.verdict_classification, "bug")
        self.assertTrue(act.is_bug)
        self.assertEqual(act.bug_code, "missing_approval_block")
        self.assertEqual(len(act.bug_diagnostics), 1)
        self.assertEqual(posted, [])  # Never posts changes_requested or passed on protocol bug!
        self.assertIn("ERROR [PROTOCOL_BUG]", stderr_buf.getvalue())
        self.assertIn("verdict=UNKNOWN", stderr_buf.getvalue())
        self.assertIn("classification=bug", stderr_buf.getvalue())

    def test_owner_review_outcome_canonicalizes_invalid_verdict_and_blocks_bypass(self) -> None:
        bad_verdict = gate.OwnerReviewOutcome(status="passed", verdict="MAYBE", summary="bogus")
        self.assertEqual(bad_verdict.verdict, "UNKNOWN")
        self.assertEqual(bad_verdict.verdict_classification, "bug")
        self.assertTrue(bad_verdict.is_bug)

        diag_outcome = gate.OwnerReviewOutcome(
            status="passed",
            verdict="APPROVE",
            summary="had bug diagnostic",
            bug_diagnostics=({"bug_code": "injected_protocol_bug", "reason": "bad"},),
        )
        self.assertTrue(diag_outcome.is_bug)

        for label, outcome in (("invalid_verdict", bad_verdict), ("bug_diagnostics", diag_outcome)):
            with self.subTest(case=label):
                posted: list[str] = []
                stderr_buf = io.StringIO()
                with tempfile.TemporaryDirectory() as td:
                    state_path = Path(td) / "attempts.json"
                    with redirect_stderr(stderr_buf):
                        act = gate.evaluate_pr_owner_gate(
                            "oahcom/AiMemoryBrainArchitecture",
                            _make_pr(4201),
                            comments=[],
                            trusted_logins=frozenset({"oahcom"}),
                            attempt_state_path=state_path,
                            run_owner_review_fn=lambda *_a, **_k: outcome,
                            post_comment_fn=lambda _r, _n, body: posted.append(body),
                        )
                self.assertEqual(act.action, "protocol_bug")
                self.assertEqual(act.status, "unknown_bug")
                self.assertEqual(act.verdict, "UNKNOWN")
                self.assertEqual(act.verdict_classification, "bug")
                self.assertTrue(act.is_bug)
                self.assertEqual(posted, [])

                # Also verify Run 2 cannot bypass when a retry trigger is present.
                posted_r2: list[str] = []
                run1_receipt = {
                    "author": {"login": "oahcom"},
                    "createdAt": "2026-12-14T00:00:00Z",
                    "body": gate._build_receipt_comment(1, SHA_HEAD, "changes_requested", "prior reject"),
                }
                retry_comment = {
                    "author": {"login": "oahcom"},
                    "createdAt": "2026-12-14T00:05:00Z",
                    "body": "/owner-review",
                }
                with tempfile.TemporaryDirectory() as td:
                    state_path = Path(td) / "attempts.json"
                    with redirect_stderr(io.StringIO()):
                        act2 = gate.evaluate_pr_owner_gate(
                            "oahcom/AiMemoryBrainArchitecture",
                            _make_pr(4202),
                            comments=[run1_receipt, retry_comment],
                            trusted_logins=frozenset({"oahcom"}),
                            attempt_state_path=state_path,
                            run_owner_review_fn=lambda *_a, **_k: outcome,
                            post_comment_fn=lambda _r, _n, body: posted_r2.append(body),
                        )
                self.assertEqual(act2.action, "protocol_bug")
                self.assertEqual(act2.status, "unknown_bug")
                self.assertEqual(act2.verdict, "UNKNOWN")
                self.assertTrue(act2.is_bug)
                self.assertEqual(posted_r2, [])

    def test_scan_outer_exception_populates_unknown_bug_metadata(self) -> None:
        def _boom_comments(_repo: str, _pr_number: int) -> list[dict[str, Any]]:
            raise RuntimeError("gh api unreachable")

        with tempfile.TemporaryDirectory() as td, redirect_stderr(io.StringIO()):
            actions = gate.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=Path(td) / "attempts.json",
                list_prs_fn=lambda _r, _b: [_make_pr(4205)],
                get_comments_fn=_boom_comments,
            )
        self.assertEqual(len(actions), 1)
        act = actions[0]
        self.assertEqual(act.action, "error")
        self.assertEqual(act.verdict, "UNKNOWN")
        self.assertEqual(act.verdict_classification, "bug")
        self.assertTrue(act.is_bug)
        self.assertTrue(act.bug_code)
        self.assertEqual(len(act.bug_diagnostics), 1)
        self.assertEqual(act.bug_diagnostics[0]["pr_number"], 4205)


class TestDownstreamConsumersTriState(unittest.TestCase):
    def test_owner_rejection_rejects_unknown_verdict_fail_closed(self) -> None:
        parsed, is_bb, reason = owner_rejection.parse_rejection_scope(
            "none", verdict="UNKNOWN", expected_owner="J"
        )
        self.assertIsNone(parsed)
        self.assertFalse(is_bb)
        self.assertIn("unsupported verdict", reason)

        unk_dec = ra.ApprovalGateDecision(
            approved=False,
            reason="System/protocol BUG (verdict=UNKNOWN) from owner(s): J (Fail-Closed)",
            unknown_owners=("J",),
            verdict="UNKNOWN",
            verdict_classification="bug",
        )
        with self.assertRaisesRegex(RuntimeError, "system/protocol BUG"):
            owner_rejection.validate_rejection_decision(unk_dec, active_pr_numbers=[4182])

    def test_owner_dispatch_parse_failure_emits_bug_diagnostic(self) -> None:
        with mock.patch.object(
            ra, "dispatch_owner_eval_with_retry", return_value=("No approval block here", SID_1)
        ):
            parsed, diag = owner_dispatch._dispatch_and_verify_owner(
                eval_argv=["echo"],
                prompt="review prompt",
                prompt_sha="0" * 64,
                owner_id="J",
                stage="module",
                round_num=1,
                last_good_sha=SHA_HEAD,
                session_db="/tmp/nonexistent.sqlite3",
                verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                owner_retry_attempts=1,
                owner_retry_delay_seconds=0.0,
                fallback_eval_cmd=None,
                sleep_fn=lambda _s: None,
                ra_mod=ra,
            )
        self.assertIsNone(parsed)
        assert diag is not None
        self.assertEqual(diag["verdict"], "UNKNOWN")
        self.assertEqual(diag["verdict_classification"], "bug")
        self.assertTrue(diag["is_bug"])
        self.assertEqual(diag["bug_code"], "missing_approval_block")

    def test_status_and_turbo_surface_unknown_bug_clearly(self) -> None:
        unk_dec = ra.ApprovalGateDecision(
            approved=False,
            reason="Owner J missing block",
            unknown_owners=("J",),
            verdict="UNKNOWN",
            verdict_classification="bug",
        )
        state, blocked, reason = rts.classify_execute_outcome(
            promoted=False,
            main_sha=SHA_MAIN,
            last_good_sha=SHA_HEAD,
            approval_decision=unk_dec,
            ejected=[],
        )
        self.assertEqual(state, "blocked")
        self.assertTrue(blocked)
        self.assertIn("PROTOCOL_BUG", reason)
        self.assertIn("verdict=UNKNOWN", reason)

        bug_action = gate.PRGateAction(
            pr_number=4182,
            head_sha=SHA_HEAD,
            action="protocol_bug",
            status="unknown_bug",
            verdict="UNKNOWN",
            verdict_classification="bug",
            is_bug=True,
            bug_code="missing_approval_block",
        )
        stderr_buf = io.StringIO()
        with tempfile.TemporaryDirectory() as td, redirect_stderr(stderr_buf):
            summary = turbo_helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-14",
                run_main_sync=False,
                run_owner_gate=True,
                ensure_repo_fn=lambda _r: Path(td),
                owner_gate_fn=lambda **_k: [bug_action],
            )
        self.assertEqual(summary["owner_gate"][0]["action"], "protocol_bug")
        self.assertEqual(summary["owner_gate"][0]["verdict"], "UNKNOWN")
        self.assertEqual(summary["owner_gate"][0]["verdict_classification"], "bug")
        self.assertTrue(summary["owner_gate"][0]["is_bug"])
        self.assertEqual(summary["owner_gate"][0]["bug_code"], "missing_approval_block")
        self.assertIn("ERROR [PROTOCOL_BUG]", stderr_buf.getvalue())

    def test_release_train_status_clean_package_import_in_isolated_subprocess(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        code = (
            "from scripts.ci import release_train_status as rts; "
            "from scripts.ci import release_approval as ra; "
            "d = ra.ApprovalGateDecision("
            "approved=False, reason='Missing required release approval(s): J', "
            "missing_owners=('J',), verdict='UNKNOWN', verdict_classification='bug'); "
            "st, blk, rsn = rts.classify_execute_outcome("
            "promoted=False, main_sha='1'*40, last_good_sha='2'*40, "
            "approval_decision=d, ejected=[]); "
            "assert st == 'blocked' and blk is True and '[PROTOCOL_BUG verdict=UNKNOWN]' in rsn, (st, blk, rsn); "
            "print('OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=_REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_eject_skips_pr_ejection_on_conflict_bug_with_batch_block(self) -> None:
        conflict_dec = ra.ApprovalGateDecision(
            approved=False,
            reason="Owner A conflicting verdicts (APPROVE + REJECT); fail-closed",
            rejected_owners=("A",),
            rejected_prs=(101,),
            batch_block=True,
            verdict="UNKNOWN",
            verdict_classification="bug",
            bug_diagnostics=({"bug_code": "conflicting_approval_blocks", "owner": "A"},),
        )
        self.assertTrue(conflict_dec.is_bug)
        self.assertIn("[PROTOCOL_BUG verdict=UNKNOWN]", rav.format_approval_blocking_reason(conflict_dec))

        gh = mock.MagicMock()
        pr = owner_gate.CandidatePR(
            number=101,
            title="Test PR",
            head_sha=SHA_HEAD,
            created_at="2026-12-14T00:00:00Z",
            is_draft=False,
            labels=["ready-for-release"],
            comments=[],
        )
        ejected: list[dict[str, Any]] = []
        sha, surviving, accepted, rebuilt = owner_gate._eject_rejected_and_rebuild_staging(
            gh,
            tmpdir="/tmp",
            integration_base_sha=SHA_BASE,
            last_good_sha=SHA_HEAD,
            today_branch="release/2026-12-14",
            staging_branch="release/2026-12-14-staging",
            integrated_prs=[],
            surviving_prs=[pr],
            accepted=[101],
            active_required=[],
            timeout_per_pr=10,
            approval_decision=conflict_dec,
            push_staging_fn=lambda: None,
            wait_for_checks_fn=lambda *_a, **_k: (True, []),
            ejected=ejected,
        )
        self.assertEqual(sha, SHA_HEAD)
        self.assertEqual([p.number for p in surviving], [101])
        self.assertEqual(accepted, [101])
        self.assertFalse(rebuilt)
        self.assertEqual(ejected, [])
        gh.eject_pr.assert_not_called()

    def test_format_approval_blocking_reason_tags_all_bugs_not_business_reject(self) -> None:
        missing_dec = ra.ApprovalGateDecision(
            approved=False,
            reason="Missing required release approval(s): J",
            missing_owners=("J",),
            verdict="UNKNOWN",
            verdict_classification="bug",
        )
        self.assertEqual(
            rav.format_approval_blocking_reason(missing_dec),
            "[PROTOCOL_BUG verdict=UNKNOWN] Missing required release approval(s): J",
        )
        reject_dec = ra.ApprovalGateDecision(
            approved=False,
            reason="Rejected by owner(s): A",
            rejected_owners=("A",),
            verdict="REJECT",
            verdict_classification="business_reject",
        )
        self.assertEqual(
            rav.format_approval_blocking_reason(reject_dec),
            "Rejected by owner(s): A",
        )


if __name__ == "__main__":
    unittest.main()
