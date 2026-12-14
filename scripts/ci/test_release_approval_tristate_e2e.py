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
class TestTriStateAuditRemediationEndToEnd(unittest.TestCase):
    def test_classify_unknown_bug_code_prefers_structured_code_over_reason_text(self) -> None:
        self.assertEqual(
            ra.classify_unknown_bug_code(
                "Localized or opaque error without English keywords",
                structured_code=ra.BUG_CODE_INVALID_VERDICT_TOKEN,
            ),
            ra.BUG_CODE_INVALID_VERDICT_TOKEN,
        )
        # Even if reason contains conflicting English tokens, structured_code is authoritative.
        self.assertEqual(
            ra.classify_unknown_bug_code(
                "missing authoritative AIMBA_RELEASE_APPROVAL block",
                structured_code=ra.BUG_CODE_ELEVEN_QUESTIONS,
            ),
            ra.BUG_CODE_ELEVEN_QUESTIONS,
        )
        # Legacy reason-only fallback remains supported.
        self.assertEqual(
            ra.classify_unknown_bug_code("Owner J: invalid verdict 'MAYBE'"),
            ra.BUG_CODE_INVALID_VERDICT_TOKEN,
        )

    def test_verify_all_to_validate_rejection_decision_real_chain_invariants(self) -> None:
        sid_3 = "33333333-3333-4333-8333-333333333333"
        # 1) forbidden_sessions collision -> unknown_owners=('B',), rejected_owners=() -> validate_rejection_decision raises BUG
        dec_forbid = ra.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                ra.OwnerApproval("B", SHA_HEAD, SID_1, "APPROVE", (), "Verified B scope."),
                ra.OwnerApproval("A", SHA_HEAD, SID_2, "APPROVE", (), "Verified A scope."),
            ],
            expected_sha=SHA_HEAD,
            forbidden_sessions=[SID_1],
        )
        self.assertFalse(dec_forbid.approved)
        self.assertEqual(dec_forbid.verdict, "UNKNOWN")
        self.assertTrue(dec_forbid.is_bug)
        self.assertEqual(dec_forbid.unknown_owners, ("B",))
        self.assertEqual(dec_forbid.rejected_owners, ())
        self.assertEqual(dec_forbid.bug_diagnostics[0]["bug_code"], "binding_protocol_error")
        with self.assertRaisesRegex(RuntimeError, r"system/protocol BUG \(verdict=UNKNOWN\)"):
            owner_rejection.validate_rejection_decision(dec_forbid, active_pr_numbers=[4182])

        # 2) session reuse across owners -> unknown_owners=('D',), rejected_owners=() -> validate_rejection_decision raises BUG
        dec_reuse = ra.verify_all_owner_approvals(
            ["B", "D"],
            "A",
            [
                ra.OwnerApproval("B", SHA_HEAD, SID_1, "APPROVE", (), "Verified B scope."),
                ra.OwnerApproval("D", SHA_HEAD, SID_1, "APPROVE", (), "Verified D scope."),
                ra.OwnerApproval("A", SHA_HEAD, SID_2, "APPROVE", (), "Verified A scope."),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_reuse.approved)
        self.assertEqual(dec_reuse.verdict, "UNKNOWN")
        self.assertTrue(dec_reuse.is_bug)
        self.assertEqual(dec_reuse.unknown_owners, ("D",))
        self.assertEqual(dec_reuse.rejected_owners, ())
        self.assertEqual(dec_reuse.bug_diagnostics[0]["bug_code"], "binding_protocol_error")
        with self.assertRaisesRegex(RuntimeError, r"system/protocol BUG \(verdict=UNKNOWN\)"):
            owner_rejection.validate_rejection_decision(dec_reuse, active_pr_numbers=[4182])

        # 3) empty-scope REJECT -> unknown_owners=('J',), rejected_owners=() -> validate_rejection_decision raises BUG
        dec_empty_rej = ra.verify_all_owner_approvals(
            ["J"],
            "A",
            [
                ra.OwnerApproval("J", SHA_HEAD, SID_1, "REJECT", (), "Rejected without PR scope.", batch_block=False),
                ra.OwnerApproval("A", SHA_HEAD, SID_2, "APPROVE", (), "Verified A scope."),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_empty_rej.approved)
        self.assertEqual(dec_empty_rej.verdict, "UNKNOWN")
        self.assertTrue(dec_empty_rej.is_bug)
        self.assertEqual(dec_empty_rej.unknown_owners, ("J",))
        self.assertEqual(dec_empty_rej.rejected_owners, ())
        self.assertEqual(dec_empty_rej.bug_diagnostics[0]["bug_code"], "malformed_approval_block")
        with self.assertRaisesRegex(RuntimeError, r"system/protocol BUG \(verdict=UNKNOWN\)"):
            owner_rejection.validate_rejection_decision(dec_empty_rej, active_pr_numbers=[4182])

        # 4) conflict_owners (same owner APPROVE + REJECT) -> unknown_owners=('B',), rejected_owners=(), batch_block=True
        dec_conflict = ra.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                ra.OwnerApproval("B", SHA_HEAD, SID_1, "APPROVE", (), "Verified B scope."),
                ra.OwnerApproval("B", SHA_HEAD, SID_2, "REJECT", (4182,), "Conflicting reject on 4182."),
                ra.OwnerApproval("A", SHA_HEAD, sid_3, "APPROVE", (), "Verified A scope."),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_conflict.approved)
        self.assertEqual(dec_conflict.verdict, "UNKNOWN")
        self.assertTrue(dec_conflict.is_bug)
        self.assertTrue(dec_conflict.batch_block)
        self.assertEqual(dec_conflict.unknown_owners, ("B",))
        self.assertEqual(dec_conflict.rejected_owners, ())
        self.assertEqual(dec_conflict.bug_diagnostics[0]["bug_code"], "conflicting_verdict_declaration")
        with self.assertRaisesRegex(RuntimeError, r"system/protocol BUG \(verdict=UNKNOWN\)"):
            owner_rejection.validate_rejection_decision(dec_conflict, active_pr_numbers=[4182])

        # 5) mixed UNKNOWN (owner J) + business REJECT (owner K) -> disjoint sets, top-level UNKNOWN/is_bug=True,
        #    NEVER treated as pure business REJECT by validate_rejection_decision or _eject_rejected_and_rebuild_staging.
        unk_j, _ = ra.parse_owner_approval_tristate(
            _block(owner="J", verdict="MAYBE", rejected_prs="none"),
            expected_owner="J",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        dec_mixed = ra.verify_all_owner_approvals(
            ["J", "K"],
            "A",
            [
                unk_j,
                ra.OwnerApproval("K", SHA_HEAD, SID_2, "REJECT", (4182,), "Real defect in PR #4182."),
                ra.OwnerApproval("A", SHA_HEAD, sid_3, "APPROVE", (), "Verified A scope."),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_mixed.approved)
        self.assertEqual(dec_mixed.verdict, "UNKNOWN")
        self.assertTrue(dec_mixed.is_bug)
        self.assertEqual(dec_mixed.unknown_owners, ("J",))
        self.assertEqual(dec_mixed.rejected_owners, ("K",))
        self.assertTrue(set(dec_mixed.unknown_owners).isdisjoint(dec_mixed.rejected_owners))
        with self.assertRaisesRegex(RuntimeError, r"system/protocol BUG \(verdict=UNKNOWN\)"):
            owner_rejection.validate_rejection_decision(dec_mixed, active_pr_numbers=[4182])

        gh = mock.MagicMock()
        pr = owner_gate.CandidatePR(
            number=4182,
            title="Mixed PR",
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
            accepted=[4182],
            active_required=[],
            timeout_per_pr=10,
            approval_decision=dec_mixed,
            push_staging_fn=lambda: None,
            wait_for_checks_fn=lambda *_a, **_k: (True, []),
            ejected=ejected,
        )
        self.assertEqual(sha, SHA_HEAD)
        self.assertEqual([p.number for p in surviving], [4182])
        self.assertEqual(accepted, [4182])
        self.assertFalse(rebuilt)
        self.assertEqual(ejected, [])
        gh.eject_pr.assert_not_called()

    def test_run_owner_approval_gate_cmd_and_issue_preserve_real_bug_codes(self) -> None:
        class _FakeGateGH:
            def __init__(self, comments: list[dict[str, Any]] | None = None) -> None:
                self._comments = comments or []
                self.ejected: list[tuple[int, str]] = []

            def _run(self, cmd: list[str], cwd: str = "") -> str:
                if "diff" in cmd and "--name-only" in cmd:
                    return "scripts/ci/release_approval.py\x00"
                if "diff" in cmd and "--stat" in cmd:
                    return "scripts/ci/release_approval.py | 2 +-"
                return ""

            def _run_with_transient_retry(self, _cmd: list[str]) -> str:
                return json.dumps([self._comments])

            def eject_pr(self, pr_number: int, reason: str) -> None:
                self.ejected.append((pr_number, reason))

        pr = owner_gate.CandidatePR(
            number=4182,
            title="Tri-state E2E PR",
            head_sha=SHA_HEAD,
            created_at="2026-12-14T00:00:00Z",
            is_draft=False,
            labels=["ready-for-release"],
            comments=[],
        )
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.sqlite3"
            db.write_text("", encoding="utf-8")

            # 1) --chatgpt-eval-cmd path: invalid verdict token MUST NOT degrade to missing_approval_block
            gh_cmd = _FakeGateGH()
            bad_verdict_reply = _block(owner="J", sha=SHA_HEAD, session_id=SID_1, verdict="MAYBE", rejected_prs="none")
            with (
                mock.patch.object(owner_gate.ra, "load_release_owners_from_git", return_value={"owners": {}}),
                mock.patch.object(owner_gate.ra, "resolve_impacted_owners", return_value=(["J"], "A")),
                mock.patch.object(owner_gate.ra, "find_orphan_paths", return_value=[]),
                mock.patch.object(owner_gate.ra, "build_owner_review_prompt", return_value="Owner J prompt"),
                mock.patch.object(owner_gate.ra, "dispatch_owner_eval_with_retry", return_value=(bad_verdict_reply, SID_1)),
                redirect_stderr(io.StringIO()),
            ):
                _sha, _acc, dec_cmd, diags_cmd, _owners, _chief = owner_gate.run_owner_approval_gate(
                    gh_cmd,
                    "oahcom/AiMemoryBrainArchitecture",
                    td,
                    SHA_MAIN,
                    SHA_BASE,
                    SHA_HEAD,
                    "release/2026-12-14",
                    "staging/2026-12-14",
                    [],
                    [pr],
                    ["pytest"],
                    timeout_per_pr=30,
                    chatgpt_eval_cmd="echo mock",
                    approval_issue=None,
                    session_db=str(db),
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                    find_verified_owner_session_fn=lambda *_a, **_k: None,
                    sleep_fn=lambda _s: None,
                )
            assert dec_cmd is not None
            self.assertFalse(dec_cmd.approved)
            self.assertEqual(dec_cmd.verdict, "UNKNOWN")
            self.assertTrue(dec_cmd.is_bug)
            self.assertEqual(dec_cmd.unknown_owners, ("J",))
            self.assertEqual(dec_cmd.rejected_owners, ())
            self.assertEqual(dec_cmd.bug_diagnostics[0]["bug_code"], "invalid_verdict_token")
            self.assertEqual(diags_cmd[0]["bug_code"], "invalid_verdict_token")
            self.assertEqual(gh_cmd.ejected, [])

            # 2) --chatgpt-eval-cmd path: sqlite_verify failure preserves binding_protocol_error
            good_reply = _block(owner="J", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
            with (
                mock.patch.object(owner_gate.ra, "load_release_owners_from_git", return_value={"owners": {}}),
                mock.patch.object(owner_gate.ra, "resolve_impacted_owners", return_value=(["J"], "A")),
                mock.patch.object(owner_gate.ra, "find_orphan_paths", return_value=[]),
                mock.patch.object(owner_gate.ra, "build_owner_review_prompt", return_value="Owner J prompt"),
                mock.patch.object(owner_gate.ra, "dispatch_owner_eval_with_retry", return_value=(good_reply, SID_1)),
                redirect_stderr(io.StringIO()),
            ):
                _sha, _acc, dec_bind, _diags_bind, _owners, _chief = owner_gate.run_owner_approval_gate(
                    _FakeGateGH(),
                    "oahcom/AiMemoryBrainArchitecture",
                    td,
                    SHA_MAIN,
                    SHA_BASE,
                    SHA_HEAD,
                    "release/2026-12-14",
                    "staging/2026-12-14",
                    [],
                    [pr],
                    ["pytest"],
                    timeout_per_pr=30,
                    chatgpt_eval_cmd="echo mock",
                    approval_issue=None,
                    session_db=str(db),
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=lambda *_a, **_k: (False, "session_prompt_sha_mismatch"),
                    find_verified_owner_session_fn=lambda *_a, **_k: None,
                    sleep_fn=lambda _s: None,
                )
            assert dec_bind is not None
            self.assertEqual(dec_bind.verdict, "UNKNOWN")
            self.assertEqual(dec_bind.unknown_owners, ("J",))
            self.assertEqual(dec_bind.bug_diagnostics[0]["bug_code"], "binding_protocol_error")

            # 3) --approval-issue path: missing 11Q preserves eleven_questions_protocol_error (ignoring chatter & other owners)
            from scripts.ci import release_train_eleven_questions as eq
            eq_prompt = (
                "# MODULE OWNER RELEASE GATE — Owner J (Stage 1)\n"
                + eq.build_eleven_questions_prompt_block(release_sha=SHA_HEAD, trusted_ref="main")
            )
            gh_issue = _FakeGateGH(
                comments=[
                    {"body": "General discussion comment without approval block."},
                    {"body": _block(owner="K", sha=SHA_HEAD, session_id=SID_2, verdict="APPROVE", rejected_prs="none")},
                    {"body": good_reply},  # Owner J missing Q1-Q11!
                ]
            )
            with (
                mock.patch.object(owner_gate.ra, "load_release_owners_from_git", return_value={"owners": {}}),
                mock.patch.object(owner_gate.ra, "resolve_impacted_owners", return_value=(["J"], "A")),
                mock.patch.object(owner_gate.ra, "find_orphan_paths", return_value=[]),
                mock.patch.object(owner_gate.ra, "build_owner_review_prompt", return_value=eq_prompt),
                redirect_stderr(io.StringIO()),
            ):
                _sha, _acc, dec_issue, diags_issue, _owners, _chief = owner_gate.run_owner_approval_gate(
                    gh_issue,
                    "oahcom/AiMemoryBrainArchitecture",
                    td,
                    SHA_MAIN,
                    SHA_BASE,
                    SHA_HEAD,
                    "release/2026-12-14",
                    "staging/2026-12-14",
                    [],
                    [pr],
                    ["pytest"],
                    timeout_per_pr=30,
                    chatgpt_eval_cmd=None,
                    approval_issue=99,
                    session_db=str(db),
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                )
            assert dec_issue is not None
            self.assertFalse(dec_issue.approved)
            self.assertEqual(dec_issue.verdict, "UNKNOWN")
            self.assertTrue(dec_issue.is_bug)
            self.assertEqual(dec_issue.unknown_owners, ("J",))
            self.assertEqual(dec_issue.rejected_owners, ())
            self.assertEqual(dec_issue.bug_diagnostics[0]["bug_code"], "eleven_questions_protocol_error")
            self.assertEqual(diags_issue[0]["bug_code"], "eleven_questions_protocol_error")

    def test_default_run_owner_review_transient_rc124_rollback_and_cap_compat(self) -> None:
        def _fake_subproc(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return subprocess.CompletedProcess(cmd, 0, f"{SHA_MAIN}\n", "")
            if cmd[:4] == ["gh", "api", "--paginate", "--slurp"]:
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps([[{"filename": "scripts/ci/release_approval.py"}]]), ""
                )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        timeout_dispatch = {
            "owner_J": {
                "returncode": 124,
                "validation_ok": False,
                "validation_reason": "Owner J: eval_cmd exited with status 124",
                "stderr": "command timed out",
                "verdict": "UNKNOWN",
                "verdict_classification": "bug",
                "is_bug": True,
                "bug_code": "dispatch_protocol_error",
            }
        }
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            state_path = Path(td) / "attempts.json"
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
                    return_value=timeout_dispatch,
                ),
            ):
                # 1) _default_run_owner_review raises TransientOwnerReviewError (recognized by _is_transient_owner_review_error)
                with self.assertRaises(gate.TransientOwnerReviewError) as exc_ctx:
                    gate._default_run_owner_review(
                        "oahcom/AiMemoryBrainArchitecture",
                        _make_pr(4182),
                        eval_cmd="echo ok",
                        repo_root=repo_dir,
                    )
                self.assertTrue(gate._is_transient_owner_review_error(exc_ctx.exception))

                # 2) evaluate_pr_owner_gate rolls back on 1st transient rc=124 failure, then caps on 2nd (PR #244 1-retry cap)
                stderr_1 = io.StringIO()
                with redirect_stderr(stderr_1):
                    act1 = gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture",
                        _make_pr(4182),
                        comments=[],
                        trusted_logins=frozenset({"oahcom"}),
                        eval_cmd="echo ok",
                        repo_root=repo_dir,
                        attempt_state_path=state_path,
                        post_comment_fn=lambda *_a: None,
                    )
                self.assertEqual(act1.action, "error")
                self.assertFalse(act1.is_bug)
                self.assertEqual(act1.verdict_classification, "transient_rollback")
                self.assertIn("transient attempt rolled back", stderr_1.getvalue())

                stderr_2 = io.StringIO()
                with redirect_stderr(stderr_2):
                    act2 = gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture",
                        _make_pr(4182),
                        comments=[],
                        trusted_logins=frozenset({"oahcom"}),
                        eval_cmd="echo ok",
                        repo_root=repo_dir,
                        attempt_state_path=state_path,
                        post_comment_fn=lambda *_a: None,
                    )
                self.assertEqual(act2.action, "error")
                self.assertIn("transient rollback cap reached", stderr_2.getvalue())

                # 3rd call must see attempt_already_recorded (fail-closed, zero additional dispatch)
                act3 = gate.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    _make_pr(4182),
                    comments=[],
                    trusted_logins=frozenset({"oahcom"}),
                    eval_cmd="echo ok",
                    repo_root=repo_dir,
                    attempt_state_path=state_path,
                    post_comment_fn=lambda *_a: None,
                )
                self.assertEqual(act3.action, "attempt_already_recorded")
                self.assertEqual(act3.run_number, 1)

                # 3) Run 2 preserves retry label when rolled back on transient error
                removed_labels: list[int] = []
                run1_receipt = {
                    "author": {"login": "oahcom"},
                    "createdAt": "2026-12-14T00:00:00Z",
                    "body": gate._build_receipt_comment(1, SHA_HEAD, "changes_requested", "prior reject"),
                }
                pr_r2 = _make_pr(4183)
                pr_r2["labels"] = [{"name": gate.RETRY_LABEL}]
                with redirect_stderr(io.StringIO()):
                    act_r2 = gate.evaluate_pr_owner_gate(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr_r2,
                        comments=[run1_receipt],
                        trusted_logins=frozenset({"oahcom"}),
                        eval_cmd="echo ok",
                        repo_root=repo_dir,
                        attempt_state_path=Path(td) / "attempts_r2.json",
                        post_comment_fn=lambda *_a: None,
                        remove_retry_label_fn=lambda _r, n: removed_labels.append(n),
                    )
                self.assertEqual(act_r2.action, "error")
                self.assertEqual(act_r2.run_number, 1)
                self.assertEqual(removed_labels, [])

if __name__ == "__main__":
    unittest.main()
