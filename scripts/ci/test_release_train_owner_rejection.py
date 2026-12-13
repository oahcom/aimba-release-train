"""Real-Git regression tests for Issue #34: PR-level Owner REJECT isolation and safe replay."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import release_approval as ra
from _test_owner_rejection_helpers import (
    _LocalRemoteGH,
    _git,
    _init_real_git_fixture,
    _make_integrated_pr,
)
from release_train_integration_evidence import _patch_id
from release_train_owner_rejection import (
    ReplayConflictError,
    format_integrated_pr_rejection_comment,
    isolate_and_replay_remaining_prs,
    notify_rejected_integrated_prs,
    parse_rejection_scope,
)
from release_train_promotion_entry import run_decoupled_promotion_with_owner_gate
from release_train_promotion_split import PromotionCandidate, _resolve_candidate_commit_shas, promote_decoupled_batch
from release_train_selection import CandidatePR


class OwnerRejectionIsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.today_branch = "release/2026-12-09"
        self.now = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
        self.lock_path = self.root / "rt.lock"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_1_five_integrated_prs_reject_one_replays_reapproves_and_preserves_today_branch(self) -> None:
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        sel_prs: List[CandidatePR] = []
        sha_map: Dict[int, str] = {}
        for pr_num in (101, 102, 103, 104, 105):
            sha, _, sel = _make_integrated_pr(
                work,
                today_branch=self.today_branch,
                pr_number=pr_num,
                filename=f"mod_{pr_num}.txt",
                content=f"feature from PR #{pr_num}\n",
            )
            sel_prs.append(sel)
            sha_map[pr_num] = sha

        today_sha_before = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")
        gh = _LocalRemoteGH()
        phase2_tx_seen: Dict[str, Any] = {}
        owner_rounds: List[Tuple[str, List[int]]] = []

        def fake_owner_gate(
            _gh: Any, _repo: str, _repo_dir: str, _main: str, _ibase: str,
            target_sha: str, _today: str, _staging: str,
            exact_integrated: List[CandidatePR], exact_surviving: List[CandidatePR],
            _req: Sequence[str], **_kwargs: Any,
        ) -> Tuple[Any, ...]:
            reviewed_nums = [p.number for p in [*exact_integrated, *exact_surviving]]
            owner_rounds.append((target_sha, reviewed_nums))
            if len(owner_rounds) == 1:
                rej_ap = ra.OwnerApproval(
                    owner="C",
                    release_sha=target_sha,
                    session_id="sess-owner-c-round1",
                    verdict="REJECT",
                    rejected_prs=(103,),
                    summary="PR #103 introduces unsafe fallback in mod_103.txt",
                )
                decision = ra.ApprovalGateDecision(
                    approved=False,
                    reason="Release rejected by owner(s): C",
                    rejected_owners=("C",),
                    rejected_prs=(103,),
                    approvals=(rej_ap,),
                )
                return target_sha, reviewed_nums, decision, [], ["C"], "A"
            ok_ap = ra.OwnerApproval(
                owner="A",
                release_sha=target_sha,
                session_id="sess-owner-a-round2",
                verdict="APPROVE",
                rejected_prs=(),
                summary="Verified isolated 4-PR replay without PR #103",
            )
            decision = ra.ApprovalGateDecision(
                approved=True,
                reason="All required owners approved (C, A)",
                approvals=(ok_ap,),
            )
            return target_sha, reviewed_nums, decision, [], ["C"], "A"

        def fake_phase2(_gh: Any, _repo_dir: str, tx: Dict[str, Any], *_args: Any, **_kwargs: Any) -> str:
            phase2_tx_seen.update(tx)
            _git(work, "push", "origin", f"{tx['target_sha']}:refs/heads/main")
            return f"{tx['tag_base']}-1"

        ejected_log: List[Dict[str, Any]] = []
        final_sha, accepted, decision, _diags, _owners, _chief, tag, promoted = run_decoupled_promotion_with_owner_gate(
            gh,
            repo="oahcom/aimba-release-train",
            repo_dir=str(work),
            lock_path=self.lock_path,
            today_branch=self.today_branch,
            staging_branch="release-staging/base",
            tag_base="v2026.12.09",
            main_sha=main_sha,
            last_good_sha=today_sha_before,
            integrated_prs=sel_prs,
            surviving_prs=[],
            active_required=("pytest",),
            timeout_per_pr=60,
            batch_size=5,
            target_now=self.now,
            chatgpt_eval_cmd=None,
            approval_issue=None,
            session_db=None,
            ejected=ejected_log,
            push_staging_fn=lambda: None,
            wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            verify_review_evidence_fn=lambda *_a, **_kw: (True, "OK"),
            session_verifier=None,
            verify_owner_session_fn=lambda *_a, **_kw: (True, "OK"),
            run_owner_approval_gate_fn=fake_owner_gate,
            on_promotion_started=lambda: None,
            write_tx_checkpoint_fn=lambda *_a, **_kw: None,
            clear_tx_checkpoint_fn=lambda *_a, **_kw: None,
            run_phase2_promotion_fn=fake_phase2,
            integrated_commit_shas=sha_map,
        )

        self.assertTrue(promoted)
        self.assertEqual(tag, "v2026.12.09-1")
        self.assertEqual(accepted, [101, 102, 104, 105])
        self.assertTrue(decision.approved)
        self.assertEqual(len(owner_rounds), 2)
        self.assertEqual(owner_rounds[0][1], [101, 102, 103, 104, 105])
        self.assertEqual(owner_rounds[1][1], [101, 102, 104, 105])
        self.assertNotEqual(owner_rounds[0][0], owner_rounds[1][0])
        self.assertTrue(phase2_tx_seen.get("partial_batch"))

        # Verify promoted main tree has PR 101,102,104,105 and does NOT have PR 103
        promoted_files = set(_git(bare, "ls-tree", "--name-only", final_sha).splitlines())
        self.assertEqual(promoted_files, {"base.txt", "mod_101.txt", "mod_102.txt", "mod_104.txt", "mod_105.txt"})

        # Verify remote today_branch was NEVER rewritten
        today_sha_after = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")
        self.assertEqual(today_sha_after, today_sha_before)

        # Verify traceable comment posted on rejected integrated PR #103
        self.assertEqual(len(gh.comments), 1)
        c_pr, c_body = gh.comments[0]
        self.assertEqual(c_pr, 103)
        self.assertIn("`C`", c_body)
        self.assertIn("`sess-owner-c-round1`", c_body)
        self.assertIn("PR #103 introduces unsafe fallback in mod_103.txt", c_body)
        self.assertIn(self.today_branch, c_body)

    def test_2_cascade_replay_conflict_chain_fails_closed_without_mutating_branches(self) -> None:
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        # PR #201 touches shared.txt line 1; PR #202 modifies shared.txt; PR #203 modifies the same line building on #202
        _, c201, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=201,
            filename="independent.txt", content="ok\n",
        )
        _, c202, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=202,
            filename="shared.txt", content="line1-from-202\n",
        )
        _, c203, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=203,
            filename="shared.txt", content="line1-from-202-extended-by-203\n",
        )

        today_sha_before = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")
        gh = _LocalRemoteGH()

        # Direct call without cascade_skipped_out keeps strict fail-closed ReplayConflictError
        with self.assertRaises(ReplayConflictError) as ctx:
            isolate_and_replay_remaining_prs(
                [c201, c202, c203],
                rejected_prs=[202],
                base_sha=main_sha,
                staging_branch="release-staging/strict-check",
                repo_dir=str(work),
                resolve_candidate_commits=lambda _d, c, _b, exclude_refs=(): ([c.sha], None),
            )
        self.assertEqual(ctx.exception.rejected_prs, (202,))
        self.assertTrue(any(item["pr_number"] == 203 for item in ctx.exception.conflict_chain))
        self.assertIn("PR #203", str(ctx.exception))
        self.assertEqual(_git(bare, "rev-parse", "refs/heads/main"), main_sha)
        self.assertEqual(_git(bare, "rev-parse", f"refs/heads/{self.today_branch}"), today_sha_before)

        # Decoupled promotion cascade-skips dependent #203 and still cherry-picks independent #201 onto main
        def reject_202_then_approve(target_sha: str, prepared_prs: Sequence[int], _staging: str) -> Tuple[str, Any, Sequence[int]]:
            if 202 in prepared_prs:
                decision = ra.ApprovalGateDecision(
                    approved=False,
                    reason="Release rejected by owner(s): B",
                    rejected_owners=("B",),
                    rejected_prs=(202,),
                    approvals=(
                        ra.OwnerApproval(
                            owner="B",
                            release_sha=target_sha,
                            session_id="sess-b-conflict",
                            verdict="REJECT",
                            rejected_prs=(202,),
                            summary="PR #202 has a bug in shared.txt",
                        ),
                    ),
                )
                return target_sha, decision, prepared_prs
            decision = ra.ApprovalGateDecision(
                approved=True,
                reason="All required owners approved",
                approvals=(),
            )
            return target_sha, decision, prepared_prs

        res = promote_decoupled_batch(
            gh,
            repo="oahcom/aimba-release-train",
            repo_dir=str(work),
            today_branch=self.today_branch,
            tag_base="v2026.12.09",
            candidates=[c201, c202, c203],
            lock_path=self.lock_path,
            required_checks=("pytest",),
            review_verifier=lambda *_a, **_kw: (True, "OK"),
            verify_candidate_ci=lambda *_a, **_kw: (True, []),
            expected_main_sha=main_sha,
            now=self.now,
            write_tx_checkpoint=lambda *_a, **_kw: None,
            clear_tx_checkpoint=lambda *_a, **_kw: None,
            run_phase2_promotion_fn=lambda _g, cwd, tx, *_a, **_kw: (
                _git(Path(cwd), "push", "origin", f"{tx['target_sha']}:refs/heads/main"),
                "v2026.12.09-1",
            )[1],
            owner_approval_callback=reject_202_then_approve,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (201,))
        stages_by_pr = {item.pr_number: item.stage for item in res.ejected}
        self.assertEqual(stages_by_pr.get(202), "owner_reject")
        self.assertEqual(stages_by_pr.get(203), "owner_reject_cascade")
        # main received #201 (independent.txt) while today_branch was not rewritten
        self.assertIn("independent.txt", _git(bare, "ls-tree", "--name-only", "refs/heads/main"))
        self.assertNotIn("shared.txt", _git(bare, "ls-tree", "--name-only", "refs/heads/main"))
        self.assertEqual(_git(bare, "rev-parse", f"refs/heads/{self.today_branch}"), today_sha_before)

    def test_2b_per_pr_merge_back_conflict_skips_only_conflicting_pr(self) -> None:
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _, c211, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=211,
            filename="clean_a.txt", content="a\n",
        )
        _, c212, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=212,
            filename="conflict.txt", content="from-212\n",
        )
        _, c213, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=213,
            filename="clean_b.txt", content="b\n",
        )
        today_sha = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")
        cascade_skipped: List[Dict[str, Any]] = []
        # Simulate merge_tree_conflicts flagging only the replay containing c213 while c211 is clean
        orig_mtc = __import__("scripts.ci.release_train_owner_rejection", fromlist=["merge_tree_conflicts"]).merge_tree_conflicts
        call_idx = [0]

        def fake_mtc(ref_a: str, ref_b: str, run_git_fn: Any) -> Tuple[Optional[bool], List[str]]:
            call_idx[0] += 1
            if call_idx[0] == 1:
                return False, []  # base vs convergence_ref is clean
            if call_idx[0] == 2:
                return False, []  # after c211 is clean
            return True, ["conflict.txt"]  # after c213 triggers merge-back conflict

        import scripts.ci.release_train_owner_rejection as rej_mod
        rej_mod.merge_tree_conflicts = fake_mtc  # type: ignore[assignment]
        try:
            replayed_sha, replayed_cands = isolate_and_replay_remaining_prs(
                [c211, c212, c213],
                rejected_prs=[212],
                base_sha=main_sha,
                staging_branch="release-staging/merge-back-per-pr",
                repo_dir=str(work),
                resolve_candidate_commits=lambda _d, c, _b, exclude_refs=(): ([c.sha], None),
                convergence_ref=today_sha,
                cascade_skipped_out=cascade_skipped,
            )
        finally:
            rej_mod.merge_tree_conflicts = orig_mtc  # type: ignore[assignment]

        self.assertEqual([c.pr_number for c in replayed_cands], [211])
        self.assertEqual(len(cascade_skipped), 1)
        self.assertEqual(cascade_skipped[0]["pr_number"], 213)
        self.assertEqual(cascade_skipped[0]["stage"], "owner_reject_cascade")
        self.assertIn("merge_back_conflict_with_release_branch", cascade_skipped[0]["reason"])
        self.assertIn("clean_a.txt", _git(work, "ls-tree", "--name-only", replayed_sha))
        self.assertNotIn("clean_b.txt", _git(work, "ls-tree", "--name-only", replayed_sha))

    def test_3_missing_rejected_prs_without_batch_block_fails_closed(self) -> None:
        # 3a. Parser-level Fail-Closed
        parsed_prs, is_bb, reason = parse_rejection_scope("none", verdict="REJECT", expected_owner="D")
        self.assertIsNone(parsed_prs)
        self.assertFalse(is_bb)
        self.assertIn("batch_block", reason)

        # 3b. Explicit batch_block parses cleanly
        parsed_bb, is_bb_ok, reason_bb = parse_rejection_scope("batch_block", verdict="REJECT", expected_owner="D")
        self.assertEqual(parsed_bb, ())
        self.assertTrue(is_bb_ok)
        self.assertEqual(reason_bb, "OK")

        # 3c. Gate-level Fail-Closed when REJECT decision has empty rejected_prs and batch_block=False
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _, c301, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=301,
            filename="f301.txt", content="ok\n",
        )
        gh = _LocalRemoteGH()

        def empty_reject(target_sha: str, prepared_prs: Sequence[int], _staging: str) -> Tuple[str, Any, Sequence[int]]:
            decision = ra.ApprovalGateDecision(
                approved=False,
                reason="Release rejected by owner(s): D",
                rejected_owners=("D",),
                rejected_prs=(),
                batch_block=False,
            )
            return target_sha, decision, prepared_prs

        with self.assertRaises(RuntimeError) as ctx:
            promote_decoupled_batch(
                gh,
                repo="oahcom/aimba-release-train",
                repo_dir=str(work),
                today_branch=self.today_branch,
                tag_base="v2026.12.09",
                candidates=[c301],
                lock_path=self.lock_path,
                required_checks=("pytest",),
                review_verifier=lambda *_a, **_kw: (True, "OK"),
                verify_candidate_ci=lambda *_a, **_kw: (True, []),
                expected_main_sha=main_sha,
                now=self.now,
                write_tx_checkpoint=lambda *_a, **_kw: None,
                clear_tx_checkpoint=lambda *_a, **_kw: None,
                owner_approval_callback=empty_reject,
            )
        self.assertIn("non-empty rejected_prs or explicit batch_block", str(ctx.exception))
        self.assertEqual(_git(bare, "rev-parse", "refs/heads/main"), main_sha)

    def test_4_max_owner_reject_rounds_cap_prevents_infinite_loop(self) -> None:
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        cands: List[PromotionCandidate] = []
        for pr_num in (401, 402, 403, 404):
            _, cand, _ = _make_integrated_pr(
                work, today_branch=self.today_branch, pr_number=pr_num,
                filename=f"f{pr_num}.txt", content=f"content {pr_num}\n",
            )
            cands.append(cand)
        gh = _LocalRemoteGH()
        calls = 0

        def always_reject_first(target_sha: str, prepared_prs: Sequence[int], _staging: str) -> Tuple[str, Any, Sequence[int]]:
            nonlocal calls
            calls += 1
            first_pr = prepared_prs[0]
            decision = ra.ApprovalGateDecision(
                approved=False,
                reason=f"Rejected PR #{first_pr}",
                rejected_owners=("E",),
                rejected_prs=(first_pr,),
            )
            return target_sha, decision, prepared_prs

        with self.assertRaises(RuntimeError) as ctx:
            promote_decoupled_batch(
                gh,
                repo="oahcom/aimba-release-train",
                repo_dir=str(work),
                today_branch=self.today_branch,
                tag_base="v2026.12.09",
                candidates=cands,
                lock_path=self.lock_path,
                required_checks=("pytest",),
                review_verifier=lambda *_a, **_kw: (True, "OK"),
                verify_candidate_ci=lambda *_a, **_kw: (True, []),
                expected_main_sha=main_sha,
                now=self.now,
                write_tx_checkpoint=lambda *_a, **_kw: None,
                clear_tx_checkpoint=lambda *_a, **_kw: None,
                owner_approval_callback=always_reject_first,
                max_owner_reject_rounds=2,
            )
        self.assertEqual(calls, 2)
        self.assertIn("exceeded max_owner_reject_rounds (2)", str(ctx.exception))
        self.assertEqual(_git(bare, "rev-parse", "refs/heads/main"), main_sha)

    def test_5_explicit_batch_block_and_transient_comment_error_tolerance(self) -> None:
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _, c501, _ = _make_integrated_pr(
            work, today_branch=self.today_branch, pr_number=501,
            filename="f501.txt", content="ok\n",
        )
        today_sha_before = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")
        gh = _LocalRemoteGH(fail_comment_prs=[501])

        def batch_block_reject(target_sha: str, prepared_prs: Sequence[int], _staging: str) -> Tuple[str, Any, Sequence[int]]:
            decision = ra.ApprovalGateDecision(
                approved=False,
                reason="Release rejected by owner(s): A",
                rejected_owners=("A",),
                rejected_prs=(),
                batch_block=True,
            )
            return target_sha, decision, prepared_prs

        res = promote_decoupled_batch(
            gh,
            repo="oahcom/aimba-release-train",
            repo_dir=str(work),
            today_branch=self.today_branch,
            tag_base="v2026.12.09",
            candidates=[c501],
            lock_path=self.lock_path,
            required_checks=("pytest",),
            review_verifier=lambda *_a, **_kw: (True, "OK"),
            verify_candidate_ci=lambda *_a, **_kw: (True, []),
            expected_main_sha=main_sha,
            now=self.now,
            write_tx_checkpoint=lambda *_a, **_kw: None,
            clear_tx_checkpoint=lambda *_a, **_kw: None,
            owner_approval_callback=batch_block_reject,
        )
        self.assertFalse(res.promoted)
        self.assertIn("owner_batch_block", res.diagnostics)
        self.assertEqual(_git(bare, "rev-parse", f"refs/heads/{self.today_branch}"), today_sha_before)

        # Transient API error during integrated PR notification must NOT raise
        notified, errors = notify_rejected_integrated_prs(
            gh,
            [501, 502],
            metadata_by_pr={
                501: {"owner_id": "A", "session_id": "s1", "summary": "broken", "release_sha": main_sha},
                502: {"owner_id": "B", "session_id": "s2", "summary": "bad", "release_sha": main_sha},
            },
            today_branch=self.today_branch,
        )
        self.assertEqual(notified, [502])
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["pr_number"], 501)
        comment_preview = format_integrated_pr_rejection_comment(
            502, owner_id="B", verdict_summary="bad", session_id="s2",
            today_branch=self.today_branch, release_sha=main_sha,
        )
        self.assertIn("PR #502", comment_preview)
        self.assertIn("`s2`", comment_preview)


    def test_6_partial_batch_propagates_true_to_round2_after_owner_reject_isolation(self) -> None:
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        sel_prs: List[CandidatePR] = []
        sha_map: Dict[int, str] = {}
        for pr_num in (601, 602, 603):
            sha, _, sel = _make_integrated_pr(
                work,
                today_branch=self.today_branch,
                pr_number=pr_num,
                filename=f"p6_{pr_num}.txt",
                content=f"feature {pr_num}\n",
            )
            sel_prs.append(sel)
            sha_map[pr_num] = sha

        today_sha_before = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")
        gh = _LocalRemoteGH()
        partial_batch_seen: List[Any] = []

        def gate_fn(
            _gh: Any, _repo: str, _repo_dir: str, _main: str, _ibase: str,
            target_sha: str, _today: str, _staging: str,
            exact_integrated: List[CandidatePR], exact_surviving: List[CandidatePR],
            _req: Sequence[str], **kwargs: Any,
        ) -> Tuple[Any, ...]:
            partial_batch_seen.append(kwargs.get("partial_batch"))
            reviewed_nums = [p.number for p in [*exact_integrated, *exact_surviving]]
            if len(partial_batch_seen) == 1:
                decision = ra.ApprovalGateDecision(
                    approved=False,
                    reason="Release rejected by owner(s): C",
                    rejected_owners=("C",),
                    rejected_prs=(602,),
                    approvals=(
                        ra.OwnerApproval(
                            owner="C",
                            release_sha=target_sha,
                            session_id="sess-p6-r1",
                            verdict="REJECT",
                            rejected_prs=(602,),
                            summary="Isolate PR #602",
                        ),
                    ),
                )
                return target_sha, reviewed_nums, decision, [], ["C"], "A"
            decision = ra.ApprovalGateDecision(
                approved=True,
                reason="Approved isolated batch",
                approvals=(
                    ra.OwnerApproval(
                        owner="A",
                        release_sha=target_sha,
                        session_id="sess-p6-r2",
                        verdict="APPROVE",
                        rejected_prs=(),
                        summary="Verified isolated replay with partial_batch=True",
                    ),
                ),
            )
            return target_sha, reviewed_nums, decision, [], ["C"], "A"

        def fake_phase2(_gh: Any, _repo_dir: str, tx: Dict[str, Any], *_args: Any, **_kwargs: Any) -> str:
            _git(work, "push", "origin", f"{tx['target_sha']}:refs/heads/main")
            return f"{tx['tag_base']}-1"

        _final_sha, accepted, _dec, _diags, _owners, _chief, _tag, promoted = run_decoupled_promotion_with_owner_gate(
            gh,
            repo="oahcom/aimba-release-train",
            repo_dir=str(work),
            lock_path=self.lock_path,
            today_branch=self.today_branch,
            staging_branch="release-staging/base",
            tag_base="v2026.12.09",
            main_sha=main_sha,
            last_good_sha=today_sha_before,
            integrated_prs=sel_prs,
            surviving_prs=[],
            active_required=("pytest",),
            timeout_per_pr=60,
            batch_size=3,
            target_now=self.now,
            chatgpt_eval_cmd=None,
            approval_issue=None,
            session_db=None,
            ejected=[],
            push_staging_fn=lambda: None,
            wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            verify_review_evidence_fn=lambda *_a, **_kw: (True, "OK"),
            session_verifier=None,
            verify_owner_session_fn=lambda *_a, **_kw: (True, "OK"),
            run_owner_approval_gate_fn=gate_fn,
            on_promotion_started=lambda: None,
            write_tx_checkpoint_fn=lambda *_a, **_kw: None,
            clear_tx_checkpoint_fn=lambda *_a, **_kw: None,
            run_phase2_promotion_fn=fake_phase2,
            partial_batch=False,
            integrated_commit_shas=sha_map,
        )
        self.assertTrue(promoted)
        self.assertEqual(accepted, [601, 603])
        self.assertEqual(partial_batch_seen, [False, True])


if __name__ == "__main__":
    unittest.main()
