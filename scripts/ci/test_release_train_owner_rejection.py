"""Real-Git regression tests for Issue #34: PR-level Owner REJECT isolation and safe replay."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import release_approval as ra
from release_train_integration_evidence import _patch_id
from release_train_owner_rejection import (
    ReplayConflictError,
    isolate_and_replay_remaining_prs,
    format_integrated_pr_rejection_comment,
    notify_rejected_integrated_prs,
    parse_rejection_scope,
)
from release_train_promotion_entry import run_decoupled_promotion_with_owner_gate
from release_train_promotion_split import PromotionCandidate, _resolve_candidate_commit_shas, promote_decoupled_batch
from release_train_selection import CandidatePR


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


class _LocalRemoteGH:
    """Minimal real-Git client backed by a local bare origin repository."""

    def __init__(self, *, fail_comment_prs: Sequence[int] = ()) -> None:
        self.comments: List[Tuple[int, str]] = []
        self.ejected_calls: List[Tuple[int, str]] = []
        self.fail_comment_prs = set(fail_comment_prs)

    def _run(self, args: Sequence[str], *, cwd: str | None = None, timeout: int = 120) -> str:
        proc = subprocess.run(
            list(args),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True,
        )
        return proc.stdout

    def _git_remote(self, git_args: Sequence[str], *, cwd: str | None = None, timeout: int = 120) -> str:
        return self._run(["git", *git_args], cwd=cwd, timeout=timeout)

    def comment_pr(self, pr_number: int, body: str) -> None:
        if pr_number in self.fail_comment_prs:
            raise RuntimeError(f"transient 502 commenting on PR #{pr_number}")
        self.comments.append((pr_number, body))

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected_calls.append((pr_number, reason))

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []


def _init_real_git_fixture(root: Path, today_branch: str) -> Tuple[Path, Path, str]:
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "Release Train Test")
    _git(work, "config", "user.email", "rt-test@example.com")
    _git(work, "checkout", "-B", "main")
    (work / "base.txt").write_text("base\n", encoding="utf-8")
    _git(work, "add", "base.txt")
    _git(work, "commit", "-m", "chore: initial base")
    main_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "-u", "origin", "main")
    _git(work, "checkout", "-B", today_branch, main_sha)
    _git(work, "push", "-u", "origin", today_branch)
    return bare, work, main_sha


def _make_integrated_pr(
    work: Path,
    *,
    today_branch: str,
    pr_number: int,
    filename: str,
    content: str,
    append: bool = False,
) -> Tuple[str, PromotionCandidate, CandidatePR]:
    _git(work, "checkout", today_branch)
    target = work / filename
    if append and target.exists():
        target.write_text(target.read_text(encoding="utf-8") + content, encoding="utf-8")
    else:
        target.write_text(content, encoding="utf-8")
    _git(work, "add", filename)
    _git(work, "commit", "-m", f"feat: integrated PR #{pr_number}")
    commit_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", today_branch)
    _git(work, "push", "origin", f"{commit_sha}:refs/pull/{pr_number}/head")
    comment_body = (
        '<!-- aimba-review-evidence: '
        + json.dumps({"head_sha": commit_sha, "worker_session": f"worker-{pr_number}"})
        + " -->"
    )
    promo_cand = PromotionCandidate(
        sha=commit_sha,
        pr_number=pr_number,
        head_sha=commit_sha,
        comments=(comment_body,),
        subject=f"feat: integrated PR #{pr_number}",
        is_open_pr=False,
    )
    sel_cand = CandidatePR(
        number=pr_number,
        title=f"feat: integrated PR #{pr_number}",
        head_sha=commit_sha,
        created_at="2026-12-09T00:00:00Z",
        is_draft=False,
        labels=[],
        comments=[comment_body],
    )
    return commit_sha, promo_cand, sel_cand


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

    def test_7_open_pr_with_promoted_patch_id_filtered_during_isolation_replay(self) -> None:
        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        # Land a cherry-pickable commit on main first so its patch-id is in promoted_patch_ids
        _git(work, "checkout", "main")
        (work / "already_in_main.txt").write_text("already landed\n", encoding="utf-8")
        _git(work, "add", "already_in_main.txt")
        _git(work, "commit", "-m", "feat: already in main")
        main_sha = _git(work, "rev-parse", "HEAD")
        _git(work, "push", "origin", "main")

        # Integrated PR #701 (will be rejected by Owner)
        _git(work, "checkout", "-B", self.today_branch, main_sha)
        (work / "bad_701.txt").write_text("bad 701\n", encoding="utf-8")
        _git(work, "add", "bad_701.txt")
        _git(work, "commit", "-m", "feat: integrated PR #701")
        sha_701 = _git(work, "rev-parse", "HEAD")
        _git(work, "push", "-f", "origin", self.today_branch)
        _git(work, "push", "origin", f"{sha_701}:refs/pull/701/head")
        c701 = PromotionCandidate(
            sha=sha_701, pr_number=701, head_sha=sha_701,
            comments=(), subject="feat: integrated PR #701", is_open_pr=False,
        )

        # Open PR #702 forked BEFORE main_sha, containing the same patch as already_in_main.txt + a new commit
        base_before_main = _git(work, "rev-parse", f"{main_sha}~1")
        _git(work, "checkout", "-B", "pr-702-branch", base_before_main)
        (work / "already_in_main.txt").write_text("already landed\n", encoding="utf-8")
        _git(work, "add", "already_in_main.txt")
        _git(work, "commit", "-m", "feat: duplicate patch already in main")
        (work / "new_702.txt").write_text("new 702\n", encoding="utf-8")
        _git(work, "add", "new_702.txt")
        _git(work, "commit", "-m", "feat: new work in 702")
        sha_702 = _git(work, "rev-parse", "HEAD")
        _git(work, "push", "origin", f"{sha_702}:refs/pull/702/head")
        c702 = PromotionCandidate(
            sha=sha_702, pr_number=702, head_sha=sha_702,
            comments=(), subject="feat: open PR #702", is_open_pr=True,
        )

        # Open PR #703 forked BEFORE main_sha, containing ONLY the duplicate patch already in main
        _git(work, "checkout", "-B", "pr-703-branch", base_before_main)
        (work / "already_in_main.txt").write_text("already landed\n", encoding="utf-8")
        _git(work, "add", "already_in_main.txt")
        _git(work, "commit", "-m", "feat: only duplicate patch in 703")
        sha_703 = _git(work, "rev-parse", "HEAD")
        _git(work, "push", "origin", f"{sha_703}:refs/pull/703/head")
        c703 = PromotionCandidate(
            sha=sha_703, pr_number=703, head_sha=sha_703,
            comments=(), subject="feat: open PR #703", is_open_pr=True,
        )

        gh = _LocalRemoteGH()
        rounds: List[List[int]] = []

        def owner_cb(target_sha: str, prepared_prs: Sequence[int], _staging: str) -> Tuple[str, Any, Sequence[int]]:
            rounds.append(list(prepared_prs))
            if len(rounds) == 1:
                decision = ra.ApprovalGateDecision(
                    approved=False,
                    reason="Release rejected by owner(s): B",
                    rejected_owners=("B",),
                    rejected_prs=(701,),
                    approvals=(
                        ra.OwnerApproval(
                            owner="B", release_sha=target_sha, session_id="s-701",
                            verdict="REJECT", rejected_prs=(701,), summary="Reject 701",
                        ),
                    ),
                )
                return target_sha, decision, prepared_prs
            decision = ra.ApprovalGateDecision(
                approved=True,
                reason="Approved",
                approvals=(
                    ra.OwnerApproval(
                        owner="A", release_sha=target_sha, session_id="s-702",
                        verdict="APPROVE", rejected_prs=(), summary="Verified PR #702 without duplicate patch",
                    ),
                ),
            )
            return target_sha, decision, prepared_prs

        def fake_phase2(_gh: Any, _repo_dir: str, tx: Dict[str, Any], *_args: Any, **_kwargs: Any) -> str:
            _git(work, "push", "origin", f"{tx['target_sha']}:refs/heads/main")
            return f"{tx['tag_base']}-1"

        res = promote_decoupled_batch(
            gh,
            repo="oahcom/aimba-release-train",
            repo_dir=str(work),
            today_branch=self.today_branch,
            tag_base="v2026.12.09",
            candidates=[c701, c702, c703],
            lock_path=self.lock_path,
            required_checks=("pytest",),
            review_verifier=lambda *_a, **_kw: (True, "OK"),
            verify_candidate_ci=lambda *_a, **_kw: (True, []),
            expected_main_sha=main_sha,
            now=self.now,
            write_tx_checkpoint=lambda *_a, **_kw: None,
            clear_tx_checkpoint=lambda *_a, **_kw: None,
            run_phase2_promotion_fn=fake_phase2,
            owner_approval_callback=owner_cb,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (702,))
        self.assertEqual(rounds, [[701, 702], [702]])

        # Also directly exercise isolate_and_replay_remaining_prs() with promoted_patch_ids
        dup_pid = _patch_id(main_sha, str(work))
        self.assertIsNotNone(dup_pid)
        replayed_sha, replayed_cands = isolate_and_replay_remaining_prs(
            [c701, c702, c703],
            rejected_prs=[701],
            base_sha=main_sha,
            staging_branch="release-staging/direct-pid-test",
            repo_dir=str(work),
            resolve_candidate_commits=_resolve_candidate_commit_shas,
            promoted_patch_ids={dup_pid},
        )
        self.assertNotEqual(replayed_sha, main_sha)
        self.assertEqual([c.pr_number for c in replayed_cands], [702])

    def test_unknown_patch_id_is_not_discarded_and_preexisting_branch_preserved(self) -> None:
        """Unknown patch IDs (None) must never be silently skipped, and pre-existing local branches must stay intact."""
        from unittest import mock
        import release_train_owner_rejection as ror

        _bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _git(work, "checkout", "-B", self.today_branch, main_sha)
        (work / "r801.txt").write_text("reject 801\n", encoding="utf-8")
        _git(work, "add", "r801.txt")
        _git(work, "commit", "-m", "feat: PR #801")
        sha_801 = _git(work, "rev-parse", "HEAD")
        c801 = PromotionCandidate(
            sha=sha_801, pr_number=801, head_sha=sha_801,
            comments=(), subject="feat: PR #801", is_open_pr=False,
        )

        _git(work, "checkout", "-B", "pr-802-branch", main_sha)
        (work / "keep_802.txt").write_text("keep 802\n", encoding="utf-8")
        _git(work, "add", "keep_802.txt")
        _git(work, "commit", "-m", "feat: PR #802")
        sha_802 = _git(work, "rev-parse", "HEAD")
        c802 = PromotionCandidate(
            sha=sha_802, pr_number=802, head_sha=sha_802,
            comments=(), subject="feat: PR #802", is_open_pr=True,
        )

        # Create a pre-existing local branch with the legacy deterministic name
        preexisting = "release-staging/safe-test-isolate"
        _git(work, "branch", preexisting, main_sha)

        with mock.patch.object(ror, "_patch_id", return_value=None):
            replayed_sha, replayed_cands = isolate_and_replay_remaining_prs(
                [c801, c802],
                rejected_prs=[801],
                base_sha=main_sha,
                staging_branch="release-staging/safe-test",
                repo_dir=str(work),
                resolve_candidate_commits=_resolve_candidate_commit_shas,
                promoted_patch_ids={"deadbeef" * 5},
            )
        self.assertNotEqual(replayed_sha, main_sha)
        self.assertEqual([c.pr_number for c in replayed_cands], [802])
        # Verify keep_802.txt is present in replayed commit tree
        tree_files = _git(work, "ls-tree", "--name-only", replayed_sha).splitlines()
        self.assertIn("keep_802.txt", tree_files)
        # Verify pre-existing local branch was neither overwritten nor deleted
        self.assertEqual(_git(work, "rev-parse", preexisting), main_sha)
        # Verify checkout restored to original branch and temporary isolation branch deleted
        self.assertEqual(_git(work, "rev-parse", "--abbrev-ref", "HEAD"), "pr-802-branch")
        temp_branches = [b for b in _git(work, "for-each-ref", "--format=%(refname:short)", "refs/heads/").splitlines() if b.startswith("release-staging/safe-test-isolate-")]
        self.assertEqual(temp_branches, [])

    def test_cleanup_failure_preserves_original_replay_error_and_multi_reject_metadata(self) -> None:
        """Cleanup failure in finally must not mask ReplayConflictError; multi-REJECT same owner preserves per-PR metadata."""
        from unittest import mock
        import release_train_owner_rejection as ror

        _bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        c901 = PromotionCandidate(sha=main_sha, pr_number=901, head_sha=main_sha, comments=(), subject="bad 901", is_open_pr=False)
        c902 = PromotionCandidate(sha=main_sha, pr_number=902, head_sha=main_sha, comments=(), subject="broken 902", is_open_pr=True)

        real_run_git = ror._run_git

        def fail_restore_git(repo_dir: str, args: Sequence[str], **kwargs: Any) -> Any:
            if args and args[0] == "checkout" and "-b" not in args:
                return subprocess.CompletedProcess(["git", *args], 1, "", "simulated restore failure")
            return real_run_git(repo_dir, args, **kwargs)

        with mock.patch.object(ror, "_run_git", side_effect=fail_restore_git):
            with self.assertRaises(ReplayConflictError) as ctx:
                isolate_and_replay_remaining_prs(
                    [c901, c902],
                    rejected_prs=[901],
                    base_sha=main_sha,
                    staging_branch="release-staging/cleanup-mask-test",
                    repo_dir=str(work),
                    resolve_candidate_commits=lambda *_a, **_kw: ([], "simulated_resolve_err"),
                )
        self.assertIn("simulated_resolve_err", str(ctx.exception))

        # Two REJECT submissions from the same owner citing different PRs keep distinct session/summary metadata
        sha = "a" * 40
        approvals = [
            ra.OwnerApproval(owner="B", release_sha=sha, session_id="sess-pr11", verdict="REJECT", rejected_prs=(11,), summary="PR 11 broke memory contract"),
            ra.OwnerApproval(owner="B", release_sha=sha, session_id="sess-pr12", verdict="REJECT", rejected_prs=(12,), summary="PR 12 missed lock cleanup"),
        ]
        decision = ra.verify_all_owner_approvals(["B"], "A", approvals, expected_sha=sha)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.rejected_prs, (11, 12))
        meta = ror.extract_owner_rejection_metadata(decision)
        self.assertEqual(meta[11]["session_id"], "sess-pr11")
        self.assertEqual(meta[12]["session_id"], "sess-pr12")
        self.assertIn("memory contract", meta[11]["summary"])
        self.assertIn("lock cleanup", meta[12]["summary"])

    def test_conflicting_approve_and_reject_blocks_batch_fail_closed(self) -> None:
        """Conflicting APPROVE + REJECT from the same owner must set batch_block=True and never isolate/promote."""
        _bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _git(work, "checkout", "-B", self.today_branch, main_sha)
        (work / "c1.txt").write_text("c1\n", encoding="utf-8")
        _git(work, "add", "c1.txt")
        _git(work, "commit", "-m", "feat: PR #911")
        sha1 = _git(work, "rev-parse", "HEAD")
        (work / "c2.txt").write_text("c2\n", encoding="utf-8")
        _git(work, "add", "c2.txt")
        _git(work, "commit", "-m", "feat: PR #912")
        sha2 = _git(work, "rev-parse", "HEAD")
        _git(work, "push", "-f", "origin", self.today_branch)
        c1 = PromotionCandidate(sha=sha1, pr_number=911, head_sha=sha1, comments=(), subject="PR 911", is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=912, head_sha=sha2, comments=(), subject="PR 912", is_open_pr=False)

        def conflict_cb(target_sha: str, prepared_prs: Sequence[int], _staging: str) -> Tuple[str, Any, Sequence[int]]:
            approvals = [
                ra.OwnerApproval(owner="B", release_sha=target_sha, session_id="s-ok", verdict="APPROVE", rejected_prs=(), summary="Looks good"),
                ra.OwnerApproval(owner="B", release_sha=target_sha, session_id="s-rej", verdict="REJECT", rejected_prs=(911,), summary="Reject 911"),
            ]
            dec = ra.verify_all_owner_approvals(["B"], "A", approvals, expected_sha=target_sha)
            self.assertTrue(dec.batch_block)
            return target_sha, dec, prepared_prs

        phase2_called = False
        def fake_phase2(*_a: Any, **_kw: Any) -> str:
            nonlocal phase2_called
            phase2_called = True
            return "v-never"

        res = promote_decoupled_batch(
            _LocalRemoteGH(), repo="oahcom/aimba-release-train", repo_dir=str(work),
            today_branch=self.today_branch, tag_base="v2026.12.09", candidates=[c1, c2],
            lock_path=self.lock_path, required_checks=("pytest",),
            review_verifier=lambda *_a, **_kw: (True, "OK"),
            verify_candidate_ci=lambda *_a, **_kw: (True, []),
            expected_main_sha=main_sha, now=self.now,
            write_tx_checkpoint=lambda *_a, **_kw: None, clear_tx_checkpoint=lambda *_a, **_kw: None,
            run_phase2_promotion_fn=fake_phase2, owner_approval_callback=conflict_cb,
        )
        self.assertFalse(res.promoted)
        self.assertFalse(phase2_called)
        self.assertIn("owner_batch_block", res.diagnostics)
        self.assertEqual(res.ejected, ())

    def test_stdlib_only_venv_can_import_rejection_approval_and_dispatcher(self) -> None:
        """Dispatcher venvs without PyYAML must import parse_rejection_scope and chatgpt_eval_dispatch cleanly."""
        import subprocess
        script = (
            "import sys; sys.modules['yaml'] = None; "
            "sys.path.insert(0, 'scripts/ci'); "
            "import release_train_owner_rejection as r; "
            "import release_approval as ra; "
            "import release_train_gemini_receipts as gr; "
            "import chatgpt_eval_dispatch as ced; "
            "assert callable(r.parse_rejection_scope) and callable(ced.main)"
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"Import failed without yaml: {proc.stderr}")


    def test_merge_tree_unavailable_fails_closed_initial_and_per_pr(self) -> None:
        """merge_tree_conflicts returning None must fail-closed both initially and per-PR."""
        from unittest import mock
        import release_train_owner_rejection as ror

        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _, c1, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=921, filename="a921.txt", content="a\n")
        _, c2, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=922, filename="b922.txt", content="b\n")
        today_sha = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")

        with mock.patch.object(ror, "merge_tree_conflicts", return_value=(None, [])):
            with self.assertRaisesRegex(RuntimeError, "merge-tree convergence check unavailable"):
                isolate_and_replay_remaining_prs(
                    [c1, c2], rejected_prs=[921], base_sha=main_sha,
                    staging_branch="release-staging/mt-none-init", repo_dir=str(work),
                    resolve_candidate_commits=lambda _d, c, _b, exclude_refs=(): ([c.sha], None),
                    convergence_ref=today_sha, cascade_skipped_out=[],
                )

        with mock.patch.object(ror, "merge_tree_conflicts", side_effect=[(False, []), (None, [])]):
            with self.assertRaisesRegex(RuntimeError, "merge-tree convergence check unavailable"):
                isolate_and_replay_remaining_prs(
                    [c1, c2], rejected_prs=[921], base_sha=main_sha,
                    staging_branch="release-staging/mt-none-per-pr", repo_dir=str(work),
                    resolve_candidate_commits=lambda _d, c, _b, exclude_refs=(): ([c.sha], None),
                    convergence_ref=today_sha, cascade_skipped_out=[],
                )

    def test_base_conflict_allows_clean_pr_and_skips_new_conflict_pr(self) -> None:
        """Pre-existing base conflict must allow PRs adding no new conflict files and skip only new conflicts."""
        from unittest import mock
        import release_train_owner_rejection as ror

        bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _, c1, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=931, filename="ok931.txt", content="ok\n")
        _, c2, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=932, filename="rej932.txt", content="rej\n")
        _, c3, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=933, filename="bad933.txt", content="bad\n")
        today_sha = _git(bare, "rev-parse", f"refs/heads/{self.today_branch}")
        cascade_skipped: List[Dict[str, Any]] = []

        side_effects = [
            (True, ["preexisting.txt"]),              # initial base vs convergence_ref
            (True, ["preexisting.txt"]),              # after c1: no new conflict
            (True, ["preexisting.txt", "new_c.txt"]), # after c3: introduces new_c.txt
        ]
        with mock.patch.object(ror, "merge_tree_conflicts", side_effect=side_effects):
            replayed_sha, replayed_cands = isolate_and_replay_remaining_prs(
                [c1, c2, c3], rejected_prs=[932], base_sha=main_sha,
                staging_branch="release-staging/base-conflict-inc", repo_dir=str(work),
                resolve_candidate_commits=lambda _d, c, _b, exclude_refs=(): ([c.sha], None),
                convergence_ref=today_sha, cascade_skipped_out=cascade_skipped,
            )
        self.assertEqual([c.pr_number for c in replayed_cands], [931])
        self.assertEqual(len(cascade_skipped), 1)
        self.assertEqual(cascade_skipped[0]["pr_number"], 933)
        self.assertIn("new_c.txt", cascade_skipped[0]["reason"])
        self.assertIn("ok931.txt", _git(work, "ls-tree", "--name-only", replayed_sha))
        self.assertNotIn("bad933.txt", _git(work, "ls-tree", "--name-only", replayed_sha))

    def test_resolve_err_stays_fail_closed_with_cascade_skipped_out(self) -> None:
        """resolve_candidate_commits errors must remain Fail-Closed even when cascade_skipped_out is passed."""
        _bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _, c1, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=941, filename="f941.txt", content="a\n")
        _, c2, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=942, filename="f942.txt", content="b\n")
        cascade_skipped: List[Dict[str, Any]] = []
        with self.assertRaises(ReplayConflictError):
            isolate_and_replay_remaining_prs(
                [c1, c2], rejected_prs=[941], base_sha=main_sha,
                staging_branch="release-staging/resolve-err-fc", repo_dir=str(work),
                resolve_candidate_commits=lambda *_a, **_kw: ([], "corrupt_commit_resolution"),
                cascade_skipped_out=cascade_skipped,
            )
        self.assertEqual(cascade_skipped, [])

    def test_multi_commit_pr_second_commit_conflict_rolls_back_atomically(self) -> None:
        """If commit 2 of a multi-commit PR conflicts, commit 1 is rolled back cleanly before replaying the next PR."""
        _bare, work, main_sha = _init_real_git_fixture(self.root, self.today_branch)
        _, c_rej, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=951, filename="shared951.txt", content="from-951\n")
        _git(work, "checkout", self.today_branch)
        (work / "partial952.txt").write_text("commit1-of-952\n", encoding="utf-8")
        _git(work, "add", "partial952.txt")
        _git(work, "commit", "-m", "feat: PR #952 commit 1")
        sha_952_1 = _git(work, "rev-parse", "HEAD")
        (work / "shared951.txt").write_text("from-951-plus-952\n", encoding="utf-8")
        _git(work, "add", "shared951.txt")
        _git(work, "commit", "-m", "feat: PR #952 commit 2")
        sha_952_2 = _git(work, "rev-parse", "HEAD")
        c_952 = PromotionCandidate(sha=sha_952_2, pr_number=952, head_sha=sha_952_2, comments=(), subject="PR #952", is_open_pr=False)
        _, c_953, _ = _make_integrated_pr(work, today_branch=self.today_branch, pr_number=953, filename="clean953.txt", content="ok\n")

        commit_map = {952: [sha_952_1, sha_952_2], 953: [c_953.sha]}
        cascade_skipped: List[Dict[str, Any]] = []
        replayed_sha, replayed_cands = isolate_and_replay_remaining_prs(
            [c_rej, c_952, c_953], rejected_prs=[951], base_sha=main_sha,
            staging_branch="release-staging/atomic-rollback", repo_dir=str(work),
            resolve_candidate_commits=lambda _d, c, _b, exclude_refs=(): (commit_map[c.pr_number], None),
            cascade_skipped_out=cascade_skipped,
        )
        self.assertEqual([c.pr_number for c in replayed_cands], [953])
        self.assertEqual(len(cascade_skipped), 1)
        self.assertEqual(cascade_skipped[0]["pr_number"], 952)
        files = set(_git(work, "ls-tree", "--name-only", replayed_sha).splitlines())
        self.assertIn("clean953.txt", files)
        self.assertNotIn("partial952.txt", files)
        self.assertNotIn("shared951.txt", files)

    def test_promotion_entry_cascade_skips_eject_for_integrated_only_not_open_pr(self) -> None:
        """owner_reject_cascade skips gh.eject_pr for integrated PRs but still ejects open PRs."""
        from types import SimpleNamespace
        from unittest import mock
        import release_train_promotion_entry as entry_mod

        class _StubGH:
            def __init__(self) -> None:
                self.ejected_calls: List[Tuple[int, str]] = []
                self.comments: List[Tuple[int, str]] = []

            def eject_pr(self, pr_num: int, reason: str, **_kw: Any) -> None:
                self.ejected_calls.append((pr_num, reason))

            def comment_pr(self, pr_num: int, body: str) -> None:
                self.comments.append((pr_num, body))

        gh = _StubGH()
        integrated = [SimpleNamespace(number=961, title="rej", head_sha="1" * 40, comments=()), SimpleNamespace(number=962, title="cascade-int", head_sha="2" * 40, comments=())]
        surviving = [SimpleNamespace(number=963, title="cascade-open", head_sha="c" * 40, comments=())]
        fake_split = SimpleNamespace(
            promoted=True,
            promoted_main="a" * 40,
            release_tag="v2026.12.12-1",
            accepted_prs=(964,),
            skipped_idempotent_prs=(),
            today_branch_converged=True,
            diagnostics=(),
            ejected=(
                SimpleNamespace(pr_number=961, stage="owner_reject", reason="bad"),
                SimpleNamespace(pr_number=962, stage="owner_reject_cascade", reason="cascade_replay_conflict(#961)"),
                SimpleNamespace(pr_number=963, stage="owner_reject_cascade", reason="cascade_replay_conflict(#961)"),
            ),
            owner_rejection_metadata={961: {"owner": "C", "session_id": "s1", "summary": "bad 961"}},
        )
        ejected_log: List[Dict[str, Any]] = []
        with mock.patch.object(entry_mod, "promote_approved_candidates", return_value=fake_split):
            entry_mod.run_decoupled_promotion_with_owner_gate(
                gh, repo="oahcom/aimba-release-train", repo_dir=str(self.root),
                lock_path=self.lock_path, today_branch=self.today_branch,
                staging_branch="release-staging/base", tag_base="v2026.12.12",
                main_sha="b" * 40, last_good_sha="b" * 40,
                integrated_prs=integrated, surviving_prs=surviving,
                active_required=("pytest",), timeout_per_pr=60, batch_size=4,
                target_now=self.now, chatgpt_eval_cmd=None, approval_issue=None,
                session_db=None, ejected=ejected_log,
                push_staging_fn=lambda: None, wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                verify_review_evidence_fn=lambda *_a, **_kw: (True, "OK"),
                session_verifier=None, verify_owner_session_fn=lambda *_a, **_kw: (True, "OK"),
                run_owner_approval_gate_fn=lambda *_a, **_kw: ("a" * 40, [], None, [], [], "A"),
                on_promotion_started=lambda: None, write_tx_checkpoint_fn=lambda *_a, **_kw: None,
                clear_tx_checkpoint_fn=lambda *_a, **_kw: None, run_phase2_promotion_fn=lambda *_a, **_kw: "v1",
                promote_fn=lambda *_a, **_kw: fake_split,
            )
        self.assertEqual([pr for pr, _ in gh.ejected_calls], [963])
        self.assertEqual([pr for pr, _ in gh.comments], [961])

    def test_release_train_direct_script_import_classify_retry_outcome(self) -> None:
        """Running release_train.py directly (sys.path[0]=scripts/ci) must import classify_retry_outcome cleanly."""
        import subprocess
        script = (
            "import sys; sys.path = ['scripts/ci'] + [p for p in sys.path if p not in ('', '.')]; "
            "from release_train_turbo import classify_retry_outcome; "
            "r = classify_retry_outcome(status='blocked', promoted=False, error_type='CIQueueTimeoutError', blocking_reason='timeout'); "
            "assert r[0] == 'blocked_transient'"
        )
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"Direct script import failed: {proc.stderr}")

if __name__ == "__main__":
    unittest.main()
