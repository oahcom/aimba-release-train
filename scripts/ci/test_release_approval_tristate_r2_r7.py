#!/usr/bin/env python3
"""Split tristate approval regression tests (all modules < 1,000 lines)."""
from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci._test_release_approval_tristate_helpers import (  # noqa: E402
    SHA_BASE,
    SHA_HEAD,
    SHA_MAIN,
    SID_1,
    SID_2,
    Any,
    Path,
    _block,
    _make_pr,
    gate,
    io,
    json,
    mock,
    os,
    owner_dispatch,
    owner_gate,
    owner_rejection,
    pr_preflight_cli,
    ra,
    rav,
    redirect_stderr,
    rts,
    subprocess,
    sys as _sys,
    tempfile,
    turbo_helpers,
    unittest,
)
class TestRound2ToRound7AuditRemediation(unittest.TestCase):
    def test_r2_p0_reject_forbidden_and_reused_session_fail_closed_and_per_owner_reject_scope(self) -> None:
        # 1) REJECT from forbidden_sessions must fail-closed as UNKNOWN/binding_protocol_error, never rejected_owners
        rej_forbidden = rav.OwnerApproval(
            owner="B",
            release_sha=SHA_HEAD,
            session_id=SID_1,
            verdict="REJECT",
            rejected_prs=(101,),
            summary="PR #101 has a bug",
        )
        dec_forb = rav.verify_all_owner_approvals(
            ["B"], "A", [rej_forbidden], expected_sha=SHA_HEAD, forbidden_sessions=(SID_1,)
        )
        self.assertFalse(dec_forb.approved)
        self.assertEqual(dec_forb.verdict, "UNKNOWN")
        self.assertTrue(dec_forb.is_bug)
        self.assertEqual(dec_forb.unknown_owners, ("B",))
        self.assertEqual(dec_forb.rejected_owners, ())
        self.assertEqual(dec_forb.bug_diagnostics[0]["bug_code"], "binding_protocol_error")

        # 2) REJECT reusing another owner's session_id must fail-closed as UNKNOWN/binding_protocol_error
        app_b = rav.OwnerApproval(
            owner="B", release_sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", summary="ok"
        )
        rej_c_reused = rav.OwnerApproval(
            owner="C",
            release_sha=SHA_HEAD,
            session_id=SID_1,
            verdict="REJECT",
            rejected_prs=(102,),
            summary="PR #102 fails",
        )
        dec_reuse = rav.verify_all_owner_approvals(["B", "C"], "A", [app_b, rej_c_reused], expected_sha=SHA_HEAD)
        self.assertFalse(dec_reuse.approved)
        self.assertEqual(dec_reuse.verdict, "UNKNOWN")
        self.assertTrue(dec_reuse.is_bug)
        self.assertEqual(dec_reuse.unknown_owners, ("C",))
        self.assertEqual(dec_reuse.rejected_owners, ())
        self.assertEqual(dec_reuse.bug_diagnostics[0]["bug_code"], "binding_protocol_error")

        # 3) Dual-owner REJECT: Owner C empty scope must NOT be masked by Owner B's rejected_prs
        rej_b_valid = rav.OwnerApproval(
            owner="B",
            release_sha=SHA_HEAD,
            session_id=SID_1,
            verdict="REJECT",
            rejected_prs=(101,),
            summary="PR #101 regression",
        )
        rej_c_empty = rav.OwnerApproval(
            owner="C",
            release_sha=SHA_HEAD,
            session_id=SID_2,
            verdict="REJECT",
            rejected_prs=(),
            batch_block=False,
            summary="empty scope reject",
        )
        dec_scope = rav.verify_all_owner_approvals(["B", "C"], "A", [rej_b_valid, rej_c_empty], expected_sha=SHA_HEAD)
        self.assertFalse(dec_scope.approved)
        self.assertEqual(dec_scope.verdict, "UNKNOWN")
        self.assertTrue(dec_scope.is_bug)
        self.assertEqual(dec_scope.unknown_owners, ("C",))
        self.assertEqual(dec_scope.rejected_owners, ("B",))
        self.assertEqual(dec_scope.rejected_prs, (101,))
        self.assertEqual(dec_scope.bug_diagnostics[0]["bug_code"], "malformed_approval_block")

    def test_r2_p1_1_deterministic_protocol_bug_not_misclassified_as_transient(self) -> None:
        # rc=0 with deterministic protocol bug_code whose reason contains 'TIMEOUT' or '502' MUST NOT be transient
        for bug_code, reason in (
            ("invalid_verdict_token", "Owner J: invalid verdict 'TIMEOUT'"),
            ("malformed_approval_block", "Owner J: malformed approval block mentioning 502 Bad Gateway"),
            ("", "Owner J: invalid verdict 'TIMEOUT'"),
        ):
            results = {
                "owner_J": {
                    "owner": "J",
                    "returncode": 0,
                    "validation_ok": False,
                    "validation_reason": reason,
                    "verdict": "UNKNOWN",
                    "is_bug": True,
                    "bug_code": bug_code,
                }
            }
            with self.subTest(bug_code=bug_code, reason=reason):
                self.assertFalse(gate._is_transient_dispatch_failure(results["owner_J"]))
                with self.assertRaises(gate.OwnerReviewProtocolBugError) as exc_ctx:
                    gate._evaluate_dispatch_results(4201, SHA_HEAD, results)
                expected_code = bug_code or "invalid_verdict_token"
                self.assertEqual(exc_ctx.exception.bug_code, expected_code)

        # Transport-layer failure (rc=0 without deterministic protocol bug_code, or rc=124) stays transient
        transport_res = {
            "owner_J": {
                "owner": "J",
                "returncode": 0,
                "validation_ok": False,
                "validation_reason": "upstream 502 bad gateway timeout",
                "bug_code": "dispatch_protocol_error",
            }
        }
        self.assertTrue(gate._is_transient_dispatch_failure(transport_res["owner_J"]))
        with self.assertRaises(gate.TransientOwnerReviewError):
            gate._evaluate_dispatch_results(4201, SHA_HEAD, transport_res)

    def test_r2_p1_2_cross_owner_verified_conversation_id_reuse_raises_protocol_bug(self) -> None:
        reused_results = {
            "owner_B": {
                "owner": "B",
                "returncode": 0,
                "validation_ok": True,
                "verdict": "APPROVE",
                "verified_conversation_id": SID_1,
            },
            "owner_C": {
                "owner": "C",
                "returncode": 0,
                "validation_ok": True,
                "verdict": "APPROVE",
                "verified_conversation_id": SID_1,
            },
        }
        with self.assertRaises(gate.OwnerReviewProtocolBugError) as exc_ctx:
            gate._evaluate_dispatch_results(4202, SHA_HEAD, reused_results)
        self.assertEqual(exc_ctx.exception.bug_code, "binding_protocol_error")
        self.assertEqual(exc_ctx.exception.bug_diagnostics[0]["owner"], "C")
        self.assertEqual(exc_ctx.exception.bug_diagnostics[0]["session_id"], SID_1)

        distinct_results = {
            "owner_B": {**reused_results["owner_B"], "verified_conversation_id": SID_1},
            "owner_C": {**reused_results["owner_C"], "verified_conversation_id": SID_2},
        }
        outcome = gate._evaluate_dispatch_results(4202, SHA_HEAD, distinct_results)
        self.assertEqual(outcome.status, "passed")
        self.assertEqual(outcome.verdict, "APPROVE")

    def test_r2_p1_3_issue_collector_fenced_owner_bare_mention_and_unknown_not_swallowed(self) -> None:
        from scripts.ci import release_train_owner_gate_collectors as ogc

        diags: list[dict[str, Any]] = []
        record_diag = lambda acc, **kw: acc.append(dict(kw))

        # 1) Fenced code block containing `owner: B` must NOT hide real Owner J malformed/invalid block below it
        fenced_plus_j_bug = (
            "```yaml\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            "```\n\n"
            + _block(owner="J", sha=SHA_HEAD, session_id=SID_1, verdict="MAYBE", rejected_prs="none")
        )
        res_fenced = ogc.verify_issue_owner_comments(
            [{"body": fenced_plus_j_bug}],
            owner_id="J",
            stage="module",
            round_num=1,
            last_good_sha=SHA_HEAD,
            session_db="/nonexistent",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            approval_diagnostics=diags,
            ra_mod=ra,
            record_diag_fn=record_diag,
        )
        self.assertEqual(len(res_fenced), 1)
        self.assertEqual(res_fenced[0].verdict, "UNKNOWN")
        self.assertEqual(res_fenced[0].bug_code, "invalid_verdict_token")

        # 2) Ordinary discussion mentioning bare `AIMBA_RELEASE_APPROVAL:` (no owner:/release_sha:) must NOT blame missing owner
        diags_bare: list[dict[str, Any]] = []
        bare_comment = "Please remember to post AIMBA_RELEASE_APPROVAL: once your review finishes."
        res_bare = ogc.verify_issue_owner_comments(
            [{"body": bare_comment}],
            owner_id="J",
            stage="module",
            round_num=1,
            last_good_sha=SHA_HEAD,
            session_db="/nonexistent",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            approval_diagnostics=diags_bare,
            ra_mod=ra,
            record_diag_fn=record_diag,
        )
        self.assertEqual(res_bare, [])
        self.assertEqual(diags_bare, [])

        # 3) Same Owner J has both verified APPROVE and UNKNOWN comment -> verified MUST NOT swallow unknown_candidates
        diags_mix: list[dict[str, Any]] = []
        good_j = _block(owner="J", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        bad_j = _block(owner="J", sha=SHA_HEAD, session_id=SID_2, verdict="MAYBE", rejected_prs="none")
        res_mix = ogc.verify_issue_owner_comments(
            [{"body": good_j}, {"body": bad_j}],
            owner_id="J",
            stage="module",
            round_num=1,
            last_good_sha=SHA_HEAD,
            session_db="/nonexistent",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            approval_diagnostics=diags_mix,
            ra_mod=ra,
            record_diag_fn=record_diag,
        )
        self.assertEqual(len(res_mix), 2)
        self.assertEqual({a.verdict for a in res_mix}, {"APPROVE", "UNKNOWN"})
        dec_mix = rav.verify_all_owner_approvals(
            ["J"],
            "A",
            res_mix + [rav.OwnerApproval(owner="A", release_sha=SHA_HEAD, session_id="sid-chief-3", verdict="APPROVE", summary="ok")],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_mix.approved)
        self.assertEqual(dec_mix.verdict, "UNKNOWN")
        self.assertTrue(dec_mix.is_bug)
        self.assertEqual(dec_mix.unknown_owners, ("J",))
        self.assertEqual(dec_mix.bug_diagnostics[0]["bug_code"], "invalid_verdict_token")
        self.assertEqual(diags_mix[0]["bug_code"], "invalid_verdict_token")

    def test_r2_p2_1_classify_unknown_bug_code_allowlist(self) -> None:
        self.assertEqual(
            rav.classify_unknown_bug_code("anything", structured_code="invalid_verdict_token"),
            rav.BUG_CODE_INVALID_VERDICT_TOKEN,
        )
        self.assertEqual(
            rav.classify_unknown_bug_code("invalid verdict 'MAYBE'", structured_code="unregistered_custom_code"),
            rav.BUG_CODE_INVALID_VERDICT_TOKEN,
        )
        self.assertEqual(
            rav.classify_unknown_bug_code("unrecognized failure", structured_code="unregistered_custom_code"),
            rav.BUG_CODE_UNKNOWN,
        )
        self.assertEqual(
            rav.classify_unknown_bug_code("", structured_code="unregistered_custom_code"),
            rav.BUG_CODE_UNKNOWN,
        )

    def test_r2_p2_2_run2_post_comment_transient_error_preserves_retry_label(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            removed_labels: list[int] = []
            posted_comments: list[str] = []
            run1_receipt = {
                "author": {"login": "oahcom"},
                "createdAt": "2026-12-14T00:00:00Z",
                "body": gate._build_receipt_comment(1, SHA_HEAD, "changes_requested", "prior reject"),
            }
            pr_r2 = _make_pr(4203)
            pr_r2["labels"] = [{"name": gate.RETRY_LABEL}]
            # Cycle 1: transient 503 on post_comment rolls back attempt reservation and preserves retry label
            with redirect_stderr(io.StringIO()):
                act1 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr_r2,
                    comments=[run1_receipt],
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                    post_comment_fn=lambda *_a: (_ for _ in ()).throw(
                        gate.TransientOwnerReviewError("gh pr comment #4203 failed (rc=1): 503 Service Unavailable")
                    ),
                    remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                )
            self.assertEqual(act1.action, "error")
            self.assertFalse(act1.is_bug)
            self.assertEqual(act1.verdict_classification, "transient_rollback")
            self.assertEqual(removed_labels, [])
            state_after_c1 = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertNotIn("oahcom/aimemorybrainarchitecture#4203", state_after_c1)

            # Cycle 2 (same state_path): auto-recovers, posts Run 2 receipt, and removes retry label
            with redirect_stderr(io.StringIO()):
                act2 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    pr_r2,
                    comments=[run1_receipt],
                    trusted_logins=frozenset({"oahcom"}),
                    attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                    post_comment_fn=lambda _r, _n, body: posted_comments.append(body),
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                )
            self.assertEqual(act2.action, "reviewed_run2")
            self.assertEqual(act2.status, "passed")
            self.assertFalse(act2.is_bug)
            self.assertEqual(len(posted_comments), 1)
            self.assertIn("run=2/2", posted_comments[0])
            self.assertEqual(removed_labels, [4203])

            # Rollback cap reached -> Fail-Closed removes retry label instead of deadlocking
            cap_state_path = Path(td) / "attempts_cap.json"
            cap_removed: list[int] = []
            for expected_removed in ([], [4203]):
                with redirect_stderr(io.StringIO()):
                    act_cap = gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr_r2,
                        comments=[run1_receipt],
                        trusted_logins=frozenset({"oahcom"}),
                        attempt_state_path=cap_state_path,
                        run_owner_review_fn=lambda *_a, **_k: gate.OwnerReviewOutcome("passed", "ok"),
                        post_comment_fn=lambda *_a: (_ for _ in ()).throw(
                            gate.TransientOwnerReviewError("gh pr comment #4203 failed (rc=1): 503 Service Unavailable")
                        ),
                        remove_retry_label_fn=lambda _r, n: cap_removed.append(n),
                    )
                self.assertEqual(act_cap.action, "error")
                self.assertEqual(cap_removed, expected_removed)

        # _default_post_pr_comment maps 503 stderr to TransientOwnerReviewError
        with mock.patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(["gh"], 1, "", "HTTP 503 Service Unavailable"),
        ):
            with self.assertRaises(gate.TransientOwnerReviewError):
                gate._default_post_pr_comment("oahcom/AiMemoryBrainArchitecture", 4203, "body")

    def test_r3_p1_2_issue_collector_multi_block_per_block_target_matching(self) -> None:
        from scripts.ci import release_train_owner_gate_collectors as ogc

        old_sha = "1" * 40
        # 1) Block 1 (owner: B, APPROVE) + Block 2 (owner: J, MAYBE) in the same comment
        #    Scanning for J must NOT be swallowed by Block 1's Owner mismatch.
        b_ok_plus_j_bug = (
            _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
            + "\n\n"
            + _block(owner="J", sha=SHA_HEAD, session_id=SID_2, verdict="MAYBE", rejected_prs="none")
        )
        diags_j: list[dict[str, Any]] = []
        record_diag = lambda acc, **kw: acc.append(dict(kw))
        res_j = ogc.verify_issue_owner_comments(
            [{"body": b_ok_plus_j_bug}],
            owner_id="J",
            stage="module",
            round_num=1,
            last_good_sha=SHA_HEAD,
            session_db="/nonexistent",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            approval_diagnostics=diags_j,
            ra_mod=ra,
            record_diag_fn=record_diag,
        )
        self.assertEqual(len(res_j), 1)
        self.assertEqual(res_j[0].verdict, "UNKNOWN")
        self.assertTrue(res_j[0].is_bug)
        self.assertEqual(res_j[0].bug_code, "invalid_verdict_token")
        self.assertEqual(len(diags_j), 1)
        self.assertEqual(diags_j[0]["bug_code"], "invalid_verdict_token")

        # Scanning the same comment for Owner B still succeeds cleanly
        diags_b: list[dict[str, Any]] = []
        res_b = ogc.verify_issue_owner_comments(
            [{"body": b_ok_plus_j_bug}],
            owner_id="B",
            stage="module",
            round_num=1,
            last_good_sha=SHA_HEAD,
            session_db="/nonexistent",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            approval_diagnostics=diags_b,
            ra_mod=ra,
            record_diag_fn=record_diag,
        )
        self.assertEqual(len(res_b), 1)
        self.assertEqual(res_b[0].verdict, "APPROVE")
        self.assertEqual(diags_b, [])

        # 2) Block 1 (owner: J, OLD_SHA) + Block 2 (owner: B, NEW_SHA) must NOT cross-match as (J, NEW_SHA)
        cross_block = (
            _block(owner="J", sha=old_sha, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
            + "\n\n"
            + _block(owner="B", sha=SHA_HEAD, session_id=SID_2, verdict="APPROVE", rejected_prs="none")
        )
        self.assertTrue(
            ogc._is_issue_comment_for_other_target(
                cross_block,
                owner_id="J",
                last_good_sha=SHA_HEAD,
                bug_code="binding_protocol_error",
                ra_mod=ra,
            )
        )
        diags_cross: list[dict[str, Any]] = []
        res_cross = ogc.verify_issue_owner_comments(
            [{"body": cross_block}],
            owner_id="J",
            stage="module",
            round_num=1,
            last_good_sha=SHA_HEAD,
            session_db="/nonexistent",
            expected_prompt_sha="0" * 64,
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            approval_diagnostics=diags_cross,
            ra_mod=ra,
            record_diag_fn=record_diag,
        )
        self.assertEqual(res_cross, [])
        self.assertEqual(diags_cross, [])

    def test_r3_p2_1_unregistered_bug_code_with_deterministic_reason_not_transient(self) -> None:
        bogus_res = {
            "owner": "J",
            "returncode": 0,
            "validation_ok": False,
            "is_bug": True,
            "bug_code": "bogus_code",
            "verdict": "TIMEOUT",
            "validation_reason": "Owner J: invalid verdict 'TIMEOUT'",
            "verified_conversation_id": SID_1,
        }
        self.assertTrue(gate._has_deterministic_protocol_bug_code(bogus_res))
        self.assertFalse(gate._is_transient_dispatch_failure(bogus_res))
        with self.assertRaises(gate.OwnerReviewProtocolBugError) as exc_ctx:
            gate._evaluate_dispatch_results(4301, SHA_HEAD, {"owner_J": bogus_res})
        self.assertEqual(exc_ctx.exception.bug_code, "invalid_verdict_token")

        # Known non-deterministic transport code still short-circuits to False
        transport_res = {
            "owner": "J",
            "returncode": 0,
            "validation_ok": False,
            "bug_code": "dispatch_protocol_error",
            "validation_reason": "Owner J: invalid verdict 'TIMEOUT'",
        }
        self.assertFalse(gate._has_deterministic_protocol_bug_code(transport_res))
        self.assertTrue(gate._is_transient_dispatch_failure(transport_res))

        # unknown_protocol_bug still delegates to reason classification
        unknown_code_res = {
            "owner": "J",
            "returncode": 0,
            "validation_ok": False,
            "bug_code": "unknown_protocol_bug",
            "validation_reason": "Owner J: invalid verdict 'TIMEOUT'",
        }
        self.assertTrue(gate._has_deterministic_protocol_bug_code(unknown_code_res))
        self.assertFalse(gate._is_transient_dispatch_failure(unknown_code_res))

    def test_r3_p2_2_whitespace_session_id_blocked_for_forbidden_and_reuse(self) -> None:
        # 1) Leading/trailing whitespace must NOT bypass forbidden_sessions check
        dec_forbidden = rav.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                rav.OwnerApproval(owner="B", release_sha=SHA_HEAD, session_id="  sid-worker-1\t ", verdict="APPROVE", summary="verified ok"),
                rav.OwnerApproval(owner="A", release_sha=SHA_HEAD, session_id="sid-chief-1", verdict="APPROVE", summary="verified ok"),
            ],
            expected_sha=SHA_HEAD,
            forbidden_sessions=["sid-worker-1"],
        )
        self.assertFalse(dec_forbidden.approved)
        self.assertEqual(dec_forbidden.verdict, "UNKNOWN")
        self.assertTrue(dec_forbidden.is_bug)
        self.assertEqual(dec_forbidden.unknown_owners, ("B",))
        self.assertEqual(dec_forbidden.bug_diagnostics[0]["bug_code"], "binding_protocol_error")
        self.assertEqual(dec_forbidden.bug_diagnostics[0]["session_id"], "sid-worker-1")

        # 2) Leading/trailing whitespace must NOT bypass cross-owner session reuse check
        dec_reuse = rav.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                rav.OwnerApproval(owner="B", release_sha=SHA_HEAD, session_id="sid-shared-9", verdict="APPROVE", summary="verified ok"),
                rav.OwnerApproval(owner="A", release_sha=SHA_HEAD, session_id=" sid-shared-9 ", verdict="APPROVE", summary="verified ok"),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_reuse.approved)
        self.assertEqual(dec_reuse.verdict, "UNKNOWN")
        self.assertTrue(dec_reuse.is_bug)
        self.assertEqual(dec_reuse.unknown_owners, ("A",))
        self.assertEqual(dec_reuse.bug_diagnostics[0]["bug_code"], "binding_protocol_error")
        self.assertEqual(dec_reuse.bug_diagnostics[0]["session_id"], "sid-shared-9")

    def test_r3_p2_3_out_of_scope_owner_conflict_does_not_taint_required_decision(self) -> None:
        dec = rav.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                rav.OwnerApproval(owner="B", release_sha=SHA_HEAD, session_id="sid-b-1", verdict="REJECT", rejected_prs=(101,), summary="PR #101 breaks contract"),
                rav.OwnerApproval(owner="A", release_sha=SHA_HEAD, session_id="sid-a-1", verdict="APPROVE", summary="chief ok"),
                # Out-of-scope owner Z has conflicting approvals; must not taint required_all decision
                rav.OwnerApproval(owner="Z", release_sha=SHA_HEAD, session_id="sid-z-1", verdict="APPROVE", summary="z ok"),
                rav.OwnerApproval(owner="Z", release_sha=SHA_HEAD, session_id="sid-z-2", verdict="REJECT", rejected_prs=(999,), summary="z reject"),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec.approved)
        self.assertEqual(dec.verdict, "REJECT")
        self.assertFalse(dec.is_bug)
        self.assertEqual(dec.rejected_owners, ("B",))
        self.assertEqual(dec.rejected_prs, (101,))
        self.assertEqual(dec.unknown_owners, ())

    def test_r4_p1_multiblock_comment_isolates_eleven_questions_across_owners(self) -> None:
        from scripts.ci import release_train_eleven_questions as eq
        q1_to_q11 = "\n".join(
            f"- **{qid}**: 已核对原始 diff 与测试，确认该项风险闭环无回归。"
            for qid, _ in eq.ELEVEN_QUESTIONS
        )
        multi_comment = (
            q1_to_q11
            + "\n\n"
            + _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
            + "\n\n"
            + _block(owner="J", sha=SHA_HEAD, session_id=SID_2, verdict="APPROVE", rejected_prs="none")
        )
        parsed_b, _ = ra.parse_owner_approval_tristate(
            multi_comment,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            require_eleven_questions=True,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(parsed_b.verdict, "APPROVE")
        self.assertFalse(parsed_b.is_bug)

        parsed_j, _ = ra.parse_owner_approval_tristate(
            multi_comment,
            expected_owner="J",
            expected_sha=SHA_HEAD,
            require_eleven_questions=True,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(parsed_j.verdict, "UNKNOWN")
        self.assertTrue(parsed_j.is_bug)
        self.assertEqual(parsed_j.bug_code, "eleven_questions_protocol_error")

        # Trailing-fence variant: Owner B's Q1-Q11 before fence must NOT satisfy Owner J's second block inside fence
        fenced_multi = (
            q1_to_q11
            + "\n\n```yaml\n"
            + _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
            + "\n\n"
            + _block(owner="J", sha=SHA_HEAD, session_id=SID_2, verdict="APPROVE", rejected_prs="none")
            + "\n```\n"
        )
        fenced_b, _ = ra.parse_owner_approval_tristate(
            fenced_multi,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
            require_eleven_questions=True,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(fenced_b.verdict, "APPROVE")
        fenced_j, _ = ra.parse_owner_approval_tristate(
            fenced_multi,
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_2,
            require_expected_session_id=True,
            require_eleven_questions=True,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(fenced_j.verdict, "UNKNOWN")
        self.assertTrue(fenced_j.is_bug)
        self.assertEqual(fenced_j.bug_code, "eleven_questions_protocol_error")

    def test_r4_p2_transient_rollback_none_state_path_fail_closed(self) -> None:
        self.assertFalse(
            gate._try_reserve_attempt(
                None, "oahcom/AiMemoryBrainArchitecture", 901, 1, SHA_HEAD
            )
        )
        self.assertFalse(
            gate._release_reserved_attempt(
                None, "oahcom/AiMemoryBrainArchitecture", 901, 1, SHA_HEAD
            )
        )
        self.assertFalse(
            gate._release_reserved_attempt_on_transient_error(
                None, "oahcom/AiMemoryBrainArchitecture", 901, 2, SHA_HEAD
            )
        )
        pr = {
            "number": 901,
            "headRefOid": SHA_HEAD,
            "labels": [{"name": gate.RETRY_LABEL}],
            "author": {"login": "oahcom"},
        }
        run1_receipt = {
            "author": {"login": "oahcom"},
            "createdAt": "2026-01-01T00:00:00Z",
            "body": gate._build_receipt_comment(1, SHA_HEAD, "changes_requested", "need fix"),
        }
        retry_comment = {
            "author": {"login": "oahcom"},
            "createdAt": "2026-01-01T00:05:00Z",
            "body": "/owner-review",
        }
        ai_calls: list[int] = []
        removed: list[int] = []
        with redirect_stderr(io.StringIO()):
            # Run 1 with attempt_state_path=None -> Fail-Closed (0 AI calls)
            action_r1 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                pr,
                comments=[],
                trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=None,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(1), gate.OwnerReviewOutcome("passed", "ok"))[1],
            )
            # Run 2 (/owner-review) with attempt_state_path=None -> Fail-Closed (0 AI calls, retry label cleaned)
            action_r2 = gate.evaluate_pr_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                pr,
                comments=[run1_receipt, retry_comment],
                trusted_logins=frozenset({"oahcom"}),
                attempt_state_path=None,
                run_owner_review_fn=lambda *_a, **_k: (ai_calls.append(2), gate.OwnerReviewOutcome("passed", "ok"))[1],
                remove_retry_label_fn=lambda _repo, num: removed.append(num),
            )
        self.assertEqual(action_r1.action, "attempt_already_recorded")
        self.assertEqual(action_r2.action, "attempt_already_recorded")
        self.assertEqual(ai_calls, [])
        self.assertEqual(removed, [901])

    def test_r4_p2_empty_and_whitespace_session_id_blocked_as_binding_bug(self) -> None:
        for sid_b, sid_a in (("", ""), ("   \t ", "\n  "), ("", SID_2)):
            with self.subTest(sid_b=sid_b, sid_a=sid_a):
                dec = rav.verify_all_owner_approvals(
                    ["B"],
                    "A",
                    [
                        rav.OwnerApproval(owner="B", release_sha=SHA_HEAD, session_id=sid_b, verdict="APPROVE", summary="verified ok"),
                        rav.OwnerApproval(owner="A", release_sha=SHA_HEAD, session_id=sid_a, verdict="APPROVE", summary="verified ok"),
                    ],
                    expected_sha=SHA_HEAD,
                )
                self.assertFalse(dec.approved)
                self.assertEqual(dec.verdict, "UNKNOWN")
                self.assertTrue(dec.is_bug)
                self.assertEqual(dec.bug_diagnostics[0]["bug_code"], "binding_protocol_error")

    def test_r4_p2_out_of_scope_owner_excluded_from_missing_and_binding_bug_approvals(self) -> None:
        # 1) Missing branch must exclude out-of-scope owner Z from decision.approvals
        dec_missing = rav.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                rav.OwnerApproval(owner="B", release_sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", summary="b ok"),
                rav.OwnerApproval(owner="Z", release_sha=SHA_HEAD, session_id="sid-z-1", verdict="APPROVE", summary="z ok"),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_missing.approved)
        self.assertEqual(dec_missing.missing_owners, ("A",))
        self.assertEqual([a.owner for a in dec_missing.approvals], ["B"])

        # 2) Binding-bug branch (forbidden session / reused session / empty session) must exclude owner Z
        dec_binding = rav.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                rav.OwnerApproval(owner="B", release_sha=SHA_HEAD, session_id="sid-worker-1", verdict="APPROVE", summary="b ok"),
                rav.OwnerApproval(owner="A", release_sha=SHA_HEAD, session_id=SID_2, verdict="APPROVE", summary="a ok"),
                rav.OwnerApproval(owner="Z", release_sha=SHA_HEAD, session_id="sid-z-1", verdict="APPROVE", summary="z ok"),
            ],
            expected_sha=SHA_HEAD,
            forbidden_sessions=["sid-worker-1"],
        )
        self.assertFalse(dec_binding.approved)
        self.assertEqual(dec_binding.verdict, "UNKNOWN")
        self.assertEqual(dec_binding.bug_diagnostics[0]["bug_code"], "binding_protocol_error")
        self.assertNotIn("Z", [a.owner for a in dec_binding.approvals])
        self.assertEqual({a.owner for a in dec_binding.approvals}, {"B", "A"})

    def test_r5_p2_1_other_owner_ordinary_block_does_not_mask_trailing_fence_target_block(self) -> None:
        from scripts.ci import release_train_eleven_questions as eq
        q1_to_q11 = "\n".join(
            f"- **{qid}**: 已核对原始 diff 与测试，确认该项风险闭环无回归。"
            for qid, _ in eq.ELEVEN_QUESTIONS
        )
        owner_b_block = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        owner_j_fenced = (
            "```yaml\n"
            + _block(owner="J", sha=SHA_HEAD, session_id=SID_2, verdict="APPROVE", rejected_prs="none")
            + "\n```\n"
        )
        # 1) Owner B ordinary block (with Q1-Q11) + trailing fenced Owner J block (without Q1-Q11)
        mixed_no_j_q = f"{q1_to_q11}\n\n{owner_b_block}\n\n{owner_j_fenced}"
        # Without require_eleven_questions -> Owner J parses APPROVE (not masked by Owner B's block)
        parsed_j_ok, _ = ra.parse_owner_approval_tristate(
            mixed_no_j_q,
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_2,
            require_expected_session_id=True,
            require_eleven_questions=False,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(parsed_j_ok.verdict, "APPROVE")
        self.assertFalse(parsed_j_ok.is_bug)

        # With require_eleven_questions=True -> Owner J MUST NOT borrow Owner B's Q1-Q11
        parsed_j_missing_q, _ = ra.parse_owner_approval_tristate(
            mixed_no_j_q,
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_2,
            require_expected_session_id=True,
            require_eleven_questions=True,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(parsed_j_missing_q.verdict, "UNKNOWN")
        self.assertTrue(parsed_j_missing_q.is_bug)
        self.assertEqual(parsed_j_missing_q.bug_code, "eleven_questions_protocol_error")

        # 2) Owner J provides own Q1-Q11 AFTER Owner B's block and BEFORE trailing fence -> succeeds
        mixed_with_j_q = f"{owner_b_block}\n\n{q1_to_q11}\n\n{owner_j_fenced}"
        parsed_j_with_q, _ = ra.parse_owner_approval_tristate(
            mixed_with_j_q,
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_2,
            require_expected_session_id=True,
            require_eleven_questions=True,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(parsed_j_with_q.verdict, "APPROVE")
        self.assertFalse(parsed_j_with_q.is_bug)

    def test_r5_p2_2_validate_rejection_decision_bug_guard_precedes_approved_true(self) -> None:
        from types import SimpleNamespace
        from scripts.ci import release_train_owner_rejection as rejection
        contradictory_cases = (
            SimpleNamespace(approved=True, verdict="UNKNOWN", is_bug=False, unknown_owners=(), reason="verdict_unknown"),
            SimpleNamespace(approved=True, verdict="APPROVE", is_bug=True, unknown_owners=(), reason="flag_is_bug"),
            SimpleNamespace(approved=True, verdict="APPROVE", is_bug=False, unknown_owners=("B",), reason="unknown_owner_b"),
        )
        for decision in contradictory_cases:
            with self.subTest(reason=decision.reason):
                with self.assertRaises(RuntimeError) as exc_ctx:
                    rejection.validate_rejection_decision(decision, active_pr_numbers=(101,))
                self.assertIn("Fail-Closed", str(exc_ctx.exception))

    def test_r6_p1_block_targets_owner_sha_duplicate_identity_fields_fail_closed(self) -> None:
        wrong_sha = "b" * 40
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        dup_owner_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: C\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_2}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified duplicate owner identity block should fail closed.\n"
        )
        dup_sha_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {wrong_sha}\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_2}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified duplicate release_sha identity block should fail closed.\n"
        )
        # (a) dup owner (C then B) + valid B APPROVE -> UNKNOWN
        # (b) dup release_sha (wrong then target) + valid B APPROVE -> UNKNOWN
        # (c) single duplicate identity block -> UNKNOWN
        for label, payload in (
            ("dup_owner_plus_valid_b", f"{dup_owner_block}\n\n{valid_b}"),
            ("dup_sha_plus_valid_b", f"{dup_sha_block}\n\n{valid_b}"),
            ("single_dup_owner", dup_owner_block),
            ("single_dup_sha", dup_sha_block),
        ):
            with self.subTest(case=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    ignore_other_target_blocks=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "malformed_approval_block")

        # Pure other-owner duplicate block (C then D) must NOT false-kill valid B APPROVE
        other_dup_block = dup_owner_block.replace("owner: B", "owner: D")
        parsed_ok, _ = ra.parse_owner_approval_tristate(
            f"{other_dup_block}\n\n{valid_b}",
            expected_owner="B",
            expected_sha=SHA_HEAD,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(parsed_ok.verdict, "APPROVE")
        self.assertFalse(parsed_ok.is_bug)

    def test_r7_p1_1_empty_owner_or_sha_line_does_not_cross_newline_fail_open(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        empty_owner_reject = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner:\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_2}\n"
            "verdict: REJECT\n"
            "rejected_prs: #101\n"
            "summary: Malformed empty owner reject block must fail closed.\n"
        )
        empty_sha_reject = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            "release_sha:\n"
            f"session_id: {SID_2}\n"
            "verdict: REJECT\n"
            "rejected_prs: #101\n"
            "summary: Malformed empty release_sha reject block must fail closed.\n"
        )
        self.assertTrue(rav.block_targets_owner_sha(empty_owner_reject, expected_owner="B", expected_sha=SHA_HEAD))
        self.assertTrue(rav.block_targets_owner_sha(empty_sha_reject, expected_owner="B", expected_sha=SHA_HEAD))

        for label, payload in (
            ("empty_owner_first", f"{empty_owner_reject}\n\n{valid_b}"),
            ("empty_owner_second", f"{valid_b}\n\n{empty_owner_reject}"),
            ("empty_sha_first", f"{empty_sha_reject}\n\n{valid_b}"),
            ("empty_sha_second", f"{valid_b}\n\n{empty_sha_reject}"),
        ):
            with self.subTest(case=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    ignore_other_target_blocks=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "binding_protocol_error")

    def test_r7_p2_2_approval_match_kv_end_and_eleven_questions_prefix_boundaries(self) -> None:
        from scripts.ci import release_train_eleven_questions as eq
        q1_to_q11 = "\n".join(
            f"- **{qid}**: 已核对原始 diff 与测试，确认该项风险闭环无回归。"
            for qid, _ in eq.ELEVEN_QUESTIONS
        )
        noisy_b_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified domain invariants and regression test coverage across touched files.\n"
            "unknown_extra_key: trailing-noise\n"
            "# comment line after block\n"
            "\n"
        )
        owner_j_block = _block(owner="J", sha=SHA_HEAD, session_id=SID_2, verdict="APPROVE", rejected_prs="none")
        owner_j_fenced = f"```yaml\n{owner_j_block}\n```\n"

        # Preceding block with unknown key + comment + blank lines must NOT swallow Owner J's Q1-Q11
        for label, payload in (
            ("ordinary_j", f"{noisy_b_block}\n{q1_to_q11}\n\n{owner_j_block}"),
            ("trailing_fence_j", f"{noisy_b_block}\n{q1_to_q11}\n\n{owner_j_fenced}"),
        ):
            with self.subTest(case=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="J",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_2,
                    require_expected_session_id=True,
                    require_eleven_questions=True,
                    ignore_other_target_blocks=True,
                )
                self.assertEqual(parsed.verdict, "APPROVE")
                self.assertFalse(parsed.is_bug)

        # Owner B's Q1-Q11 before noisy_b_block must still NOT satisfy Owner J without own Q1-Q11
        isolated_missing, _ = ra.parse_owner_approval_tristate(
            f"{q1_to_q11}\n\n{noisy_b_block}\n{owner_j_fenced}",
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_2,
            require_expected_session_id=True,
            require_eleven_questions=True,
            ignore_other_target_blocks=True,
        )
        self.assertEqual(isolated_missing.verdict, "UNKNOWN")
        self.assertTrue(isolated_missing.is_bug)
        self.assertEqual(isolated_missing.bug_code, "eleven_questions_protocol_error")

if __name__ == "__main__":
    unittest.main()
