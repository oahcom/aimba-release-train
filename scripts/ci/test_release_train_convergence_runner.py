"""Unit tests for Issue #324 Part 2: atomic pair bundling + automated convergence runner."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import List, Sequence, Tuple

from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
from scripts.ci.release_train_convergence import (
    BlockingAncestor,
    ConvergenceDecision,
    check_convergence_guardrails,
)
from scripts.ci.release_train_convergence_runner import (
    build_convergence_prompt,
    build_default_turbo_convergence_hook,
    call_convergence_ai_cmd,
    default_escalate_convergence,
    default_has_inflight_pr,
    execute_convergence_action,
    parse_ai_convergence_decision,
    run_transient_convergence_hook,
)
from scripts.ci.release_train_selection import _initialize_and_top_up_staging_branch
from scripts.ci.release_train_git_utils import _isolate_convergence_conflicts
from scripts.ci.release_train_convergence import enforce_replayed_pair_atomicity
from scripts.ci.release_train_turbo import CycleOutcome, TurboSupervisor, WorkIdentity
from scripts.ci._release_train_turbo_helpers import classify_retry_outcome_impl
from scripts.ci._release_train_integration_helpers import _has_hard_non_convergeable_label
from scripts.ci.test_git_gh_helpers_support import run_git


def _git(cwd: Path, *args: str) -> str:
    return run_git(cwd, *args, check=True).stdout.strip()


class _TestRepo:
    def __init__(self, root: Path) -> None:
        self.root = root
        _git(root, "init", "-q")
        _git(root, "config", "user.name", "test")
        _git(root, "config", "user.email", "test@example.com")
        self.commit("base.txt", "line1\n", "chore: base")

    def commit(self, rel: str, content: str, msg: str) -> str:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        _git(self.root, "add", rel)
        _git(self.root, "commit", "-q", "-m", msg)
        return _git(self.root, "rev-parse", "HEAD")


class ConvergenceRunnerTests(unittest.TestCase):
    def test_02_parse_ai_convergence_decision_fail_closed(self) -> None:
        sha = "a" * 40
        ok = parse_ai_convergence_decision(
            '```json\n{"action": "revert", "reason": "superseded by #410"}\n```',
            target_sha=sha,
            target_pr=301,
        )
        self.assertEqual(ok.action, "revert")
        self.assertEqual(ok.attested_commits, (sha,))
        bad = parse_ai_convergence_decision("not json at all", target_sha=sha, target_pr=301)
        self.assertEqual(bad.action, "escalate")
        self.assertIn("parse_failed", bad.reason)

    def test_03_execute_clean_revert_creates_pr_with_valid_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("bad.txt", "dirty\n", "feat: dirty (#501)")
            base_sha = repo.commit("other.txt", "good\n", "feat: good (#502)")
            created: List[Tuple[str, str, str, str, str]] = []
            dec = ConvergenceDecision("revert", sha_a, 501, "issue closed by #510", (sha_a,))
            res = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                target_subject="feat: dirty (#501)",
                base_ref=base_sha,
                open_pr_fn=lambda r, rb, br, t, b, _wt: (created.append((r, rb, br, t, b)), "https://gh/pr/600")[1],
                state_path=root / "state.json",
                revert_evidence_complete=True,
            )
            self.assertEqual(res.status, "pr_created")
            self.assertFalse(res.conflict_resolved_by_ai)
            self.assertEqual(res.pr_url, "https://gh/pr/600")
            self.assertTrue((root / "bad.txt").exists())  # caller repo_dir untouched by worktree isolation
            tree_files = _git(root, "ls-tree", "--name-only", res.branch_name).splitlines()
            self.assertNotIn("bad.txt", tree_files)
            msg = _git(root, "show", "-s", "--format=%B", res.branch_name)
            self.assertEqual(parse_retroactive_attestation_commits(msg), frozenset({sha_a}))

    def test_04_execute_conflicted_revert_calls_gemini_resolver(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("shared.txt", "line1\nfrom_A\n", "feat: A (#601)")
            base_sha = repo.commit("shared.txt", "line1\nfrom_A\nfrom_downstream\n", "feat: downstream (#602)")

            def _gemini_resolve(rdir: str, _sha: str, files: Sequence[str]) -> Tuple[str, str]:
                self.assertEqual(list(files), ["shared.txt"])
                (Path(rdir) / "shared.txt").write_text("line1\nfrom_downstream\n", encoding="utf-8")
                subprocess.run(["git", "add", "shared.txt"], cwd=rdir, check=True)
                return "resolved", "stripped A while keeping downstream"

            dec = ConvergenceDecision("revert", sha_a, 601, "superseded", (sha_a,))
            res = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                target_subject="feat: A (#601)",
                base_ref=base_sha,
                open_pr_fn=lambda *_a: "https://gh/pr/603",
                conflict_resolver_fn=_gemini_resolve,
                state_path=root / "state.json",
                revert_evidence_complete=True,
            )
            self.assertEqual(res.status, "pr_created")
            self.assertTrue(res.conflict_resolved_by_ai)
            self.assertEqual(_git(root, "show", f"{res.branch_name}:shared.txt") + "\n", "line1\nfrom_downstream\n")

    def test_05_conflicted_revert_declined_aborts_and_escalates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("shared.txt", "line1\nfrom_A\n", "feat: A (#701)")
            base_sha = repo.commit("shared.txt", "line1\nfrom_A\nfrom_downstream\n", "feat: downstream (#702)")
            escalated: List[Tuple[object, str, str]] = []
            dec = ConvergenceDecision("revert", sha_a, 701, "superseded", (sha_a,))
            res = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                target_subject="feat: A (#701)",
                base_ref=base_sha,
                escalate_fn=lambda pr, s, r: escalated.append((pr, s, r)),
                conflict_resolver_fn=lambda *_a: ("cannot_revert_cleanly", "hard downstream semantic dep"),
                state_path=root / "state.json",
                revert_evidence_complete=True,
            )
            self.assertEqual(res.status, "escalated")
            self.assertEqual(len(escalated), 1)
            self.assertEqual(_git(root, "diff", "--name-only", "--diff-filter=U"), "")

    def test_06_execute_attest_and_attempt_cap_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("good.txt", "ok\n", "feat: good (#801)")
            dec = ConvergenceDecision("attest", sha_a, 801, "valid code needed downstream", (sha_a,))
            state_file = root / "state.json"
            res1 = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                base_ref=sha_a,
                open_pr_fn=lambda *_a: "https://gh/pr/802",
                state_path=state_file,
                max_attempts=1,
            )
            self.assertEqual(res1.status, "pr_created")
            msg = _git(root, "show", "-s", "--format=%B", res1.branch_name)
            self.assertEqual(parse_retroactive_attestation_commits(msg), frozenset({sha_a}))
            # Second attempt blocked by max_attempts=1
            res2 = execute_convergence_action(
                dec,
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                base_ref=sha_a,
                state_path=state_file,
                max_attempts=1,
            )
            self.assertEqual(res2.status, "skipped_guardrail")
            self.assertIn("max_convergence_attempts_reached", res2.reason)

    def test_07_staging_init_defers_orphan_attested_commit_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            seen_verified: List[List[dict]] = []

            def fake_init_staging(staging_branch, main_sha, verified_integrated, run_git, **kwargs):
                seen_verified.append(list(verified_integrated))
                return main_sha, list(verified_integrated), []

            batch_state: dict = {}
            _initialize_and_top_up_staging_branch(
                gh=None,
                tmpdir=td,
                main_sha="0" * 40,
                today_branch="release/2026-12-15",
                staging_branch="release-staging/2026-12-15",
                integration_ref="origin/release/2026-12-15",
                cut_sha=None,
                partial_batch=False,
                raw_commit_shas=["a" * 40, "c" * 40],
                already_replayed_shas=set(),
                commit_shas=["a" * 40, "c" * 40],
                commit_shas_count=2,
                verified_integrated=[
                    {"pr_number": 3944, "attested_by_pr": 4201, "commit": {"sha": "a" * 40}},
                    {"pr_number": 4100, "commit": {"sha": "c" * 40}},
                ],
                unverified_integrated=[],
                isolated_unverified=[],
                effective_max=5,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=fake_init_staging,
                eject_replay_failures_fn=lambda *a, **kw: None,
            )
            self.assertEqual([item["pr_number"] for item in seen_verified[0]], [4100])
            self.assertTrue(batch_state["partial_batch"])
            self.assertEqual(batch_state["deferred_attested_commits"], ["a" * 40])

    def test_09_all_deferred_prevents_spin_loop_and_tail_pull_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            seen_verified: List[List[dict]] = []

            def fake_init(staging_branch, main_sha, verified_integrated, run_git, **kwargs):
                seen_verified.append(list(verified_integrated))
                if not verified_integrated:
                    return main_sha, [], []
                # Simulate B (#4201) failing cherry-pick on replay while A (#3944) succeeded
                if len(seen_verified) == 1:
                    kept = [it for it in verified_integrated if it.get("pr_number") != 4201]
                    return "head1", kept, [{"number": 4201, "commit": "b" * 40, "reason": "conflict", "transient": True}]
                return "head2", list(verified_integrated), []

            # Case A: All commits deferred -> ejected gets transient entry and partial_batch=False -> 120s backoff
            ejected_a: List[dict] = []
            bs_a: dict = {}
            _initialize_and_top_up_staging_branch(
                gh=None, tmpdir=td, main_sha="0" * 40,
                today_branch="release/2026-12-15", staging_branch="release-staging/2026-12-15",
                integration_ref="origin/release/2026-12-15", cut_sha=None, partial_batch=False,
                raw_commit_shas=["a" * 40], already_replayed_shas=set(),
                commit_shas=["a" * 40], commit_shas_count=1,
                verified_integrated=[{"pr_number": 3944, "attested_by_pr": 9999, "commit": {"sha": "a" * 40}}],
                unverified_integrated=[], isolated_unverified=[], effective_max=5, isolate_unverified=True,
                ejected=ejected_a, batch_state=bs_a, run_audit_fn=lambda _s: ([], []),
                initialize_staging_branch_fn=fake_init, eject_replay_failures_fn=lambda *a, **kw: None,
            )
            self.assertFalse(bs_a["partial_batch"])
            rc = classify_retry_outcome_impl(status="blocked", promoted=False, partial_batch=bs_a["partial_batch"], ejected=ejected_a)
            self.assertEqual(rc, ("blocked_transient", 120, "transient_replay_blocked"))

            # Case B: Real git repo where A is replayed onto staging, B fails replay -> staging resets to main_sha before top-up
            repo = _TestRepo(Path(td))
            main_sha = _git(Path(td), "rev-parse", "HEAD")
            _git(Path(td), "checkout", "-b", "release-staging/2026-12-15")
            a_sha = repo.commit("a.txt", "a\n", "A")
            _git(Path(td), "checkout", main_sha)

            def real_dirty_init(staging_branch, msha, verified_integrated, run_git, **kwargs):
                seen_verified.append(list(verified_integrated))
                run_git(["checkout", "-B", staging_branch, a_sha])
                kept = [it for it in verified_integrated if it.get("pr_number") != 4201]
                return a_sha, kept, [{"number": 4201, "commit": "b" * 40, "reason": "conflict", "transient": True}]

            seen_verified.clear()
            ejected_b: List[dict] = []
            base_b, replayed_b, _ej = _initialize_and_top_up_staging_branch(
                gh=None, tmpdir=td, main_sha=main_sha,
                today_branch="release/2026-12-15", staging_branch="release-staging/2026-12-15",
                integration_ref="origin/release/2026-12-15", cut_sha=None, partial_batch=False,
                raw_commit_shas=[a_sha, "b" * 40], already_replayed_shas=set(),
                commit_shas=[a_sha, "b" * 40], commit_shas_count=2,
                verified_integrated=[{"pr_number": 3944, "attested_by_pr": 4201, "commit": {"sha": a_sha}}],
                unverified_integrated=[], isolated_unverified=[], effective_max=0, isolate_unverified=True,
                ejected=ejected_b, batch_state={},
                run_audit_fn=lambda shas: ([{"pr_number": 4201, "commit": {"sha": "b" * 40}}] if "b" * 40 in shas else [], []),
                initialize_staging_branch_fn=real_dirty_init, eject_replay_failures_fn=lambda *a, **kw: None,
            )
            self.assertEqual(base_b, main_sha)
            self.assertEqual(replayed_b, [])
            cur_head = _git(Path(td), "rev-parse", "release-staging/2026-12-15")
            self.assertEqual(cur_head, main_sha)
            self.assertTrue(any(e.get("number") == 3944 and "atomic_rollback" in str(e.get("reason")) for e in ejected_b))

    def test_10_fail_closed_hard_labels_corrupt_state_worktree_and_diff_context(self) -> None:
        self.assertTrue(_has_hard_non_convergeable_label({"pr_meta": {"labels": [{"name": "Owner-Reject"}]}}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_meta": {"labels": ["needs-owner-triage"]}}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_meta": {"comments": [{"body": "<!-- aimba-owner-reject-isolation -->"}]}}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_meta": {
            "labels": {"nodes": []},
            "comments": {"nodes": [{"body": "<!-- aimba-owner-reject-isolation: pr=#1 -->"}]},
        }}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_meta": {
            "labels": {"nodes": [{"name": "do-not-merge"}]}, "comments": {"nodes": []},
        }}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_meta": {
            "labels": [], "comments": {"edges": []},
        }}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_meta": {"labels": None}}))
        self.assertFalse(_has_hard_non_convergeable_label({"pr_meta": {"labels": []}}))
        ok_c, rsn_c = check_convergence_guardrails(
            ConvergenceDecision("revert", "a" * 40, 10, "dup", ("a" * 40,)),
            target_subject="chore(convergence): retroactively attest #10",
        )
        self.assertFalse(ok_c)
        self.assertIn("recursive_auto_revert", rsn_c)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            orig_branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
            target = repo.commit("feat.txt", "hello-diff\n", "feat: real diff (#3944)")
            corrupt_state = root / "corrupt.json"
            corrupt_state.write_text("{bad json", encoding="utf-8")
            res_bad = execute_convergence_action(
                ConvergenceDecision("attest", target, 3944, "keep", (target,)),
                repo="oahcom/AiMemoryBrainArchitecture", release_branch="release/2026-12-15",
                repo_dir=td, base_ref=target, state_path=corrupt_state,
            )
            self.assertEqual(res_bad.status, "skipped_guardrail")
            self.assertIn("corrupt_attempt_state_fail_closed", res_bad.reason)

            # Escalate failure is never silently swallowed
            res_esc_fail = execute_convergence_action(
                ConvergenceDecision("escalate", target, 3944, "uncertain"),
                repo="oahcom/AiMemoryBrainArchitecture", release_branch="release/2026-12-15",
                repo_dir=td, escalate_fn=lambda *_a: (_ for _ in ()).throw(RuntimeError("gh 500")),
                state_path=root / "ok_state.json",
            )
            self.assertEqual(res_esc_fail.status, "failed")
            self.assertIn("escalation_failed", res_esc_fail.reason)

            # Hook passes real diff + ejection_reason, isolates worktree, and checks inflight PR
            seen_prompts: List[str] = []
            inflight_calls: List[str] = []
            ancestor = BlockingAncestor(
                sha=target, pr_number=3944, subject="feat: real diff (#3944)",
                downstream_prs=(4120,), overlapping_files=("feat.txt",), labels=("release-ejected",),
            )
            results = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture", release_branch="release/2026-12-15",
                repo_dir=td, blocking_ancestors=[ancestor], base_ref=target,
                ai_eval_fn=lambda p: (seen_prompts.append(p) or '{"action":"attest","reason":"ok"}'),
                open_pr_fn=lambda *_a: "https://gh/pr/1",
                inflight_pr_fn=lambda _r, s: (inflight_calls.append(s), False)[1],
                ejection_reasons_by_sha={target: "Failed Phase 0 replay"},
                state_path=root / "hook_ok.json",
            )
            self.assertEqual(results[0].status, "pr_created")
            self.assertEqual(len(inflight_calls), 2)
            # Post-AI TOCTOU recheck inside exclusive lock aborts without opening a duplicate PR
            toctou_calls: List[str] = []
            toctou_opened: List[str] = []
            toctou_results = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture", release_branch="release/2026-12-15",
                repo_dir=td, blocking_ancestors=[ancestor], base_ref=target,
                ai_eval_fn=lambda _p: '{"action":"attest","reason":"ok"}',
                open_pr_fn=lambda *_a: (toctou_opened.append("opened"), "https://gh/pr/dup")[1],
                inflight_pr_fn=lambda _r, s: (toctou_calls.append(s), len(toctou_calls) >= 2)[1],
                state_path=root / "hook_toctou.json",
            )
            self.assertEqual(len(toctou_calls), 2)
            self.assertEqual(toctou_opened, [])
            self.assertEqual(toctou_results[0].status, "skipped_guardrail")
            self.assertIn("inflight", toctou_results[0].reason)
            self.assertIn("hello-diff", seen_prompts[0])
            self.assertIn("Failed Phase 0 replay", seen_prompts[0])
            self.assertEqual(_git(root, "rev-parse", "--abbrev-ref", "HEAD"), orig_branch)
            self.assertTrue(default_has_inflight_pr("invalid/repo", ""))
            default_escalate_convergence("oahcom/AiMemoryBrainArchitecture", None, target, "bare")
            hook = build_default_turbo_convergence_hook(repo="oahcom/AiMemoryBrainArchitecture", repo_dir=td, ai_cmd="echo")
            self.assertIsNotNone(hook)

    def test_08_transient_convergence_hook_and_turbo_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            target = repo.commit("app.txt", "v1\n", "feat: add feature A (#3944)")
            ancestor = BlockingAncestor(
                sha=target,
                pr_number=3944,
                subject="feat: add feature A (#3944)",
                downstream_prs=(4120,),
                overlapping_files=("app.txt",),
                labels=("release-ejected",),
            )
            prompt = build_convergence_prompt(ancestor, release_branch="release/2026-12-15")
            self.assertIn("3944", prompt)
            self.assertIn("NEVER revert", prompt)
            self.assertEqual(call_convergence_ai_cmd(prompt, ai_cmd=[]), "")

            results = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                blocking_ancestors=[ancestor],
                base_ref=target,
                ai_eval_fn=lambda _p: '{"action":"attest","reason":"valid ancestor needed downstream"}',
                open_pr_fn=lambda *_a: "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/9999",
                inflight_pr_fn=lambda _r, _s: False,
                state_path=root / "hook_state.json",
            )
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, "pr_created")
            self.assertEqual(results[0].action, "attest")

            hook_calls: List[str] = []
            ident = WorkIdentity(
                cst_date="2026-12-15",
                main_sha="1" * 40,
                today_branch="release/2026-12-15",
                today_branch_sha="2" * 40,
                eligible_prs=(4120,),
            )

            def _failing_hook(out: CycleOutcome, _id: WorkIdentity) -> None:
                hook_calls.append(out.blocker_kind)
                raise RuntimeError("boom")

            sup = TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=["true"],
                lock_file=str(root / "rt.lock"),
                baseline_digest_path=root / "digest.md",
                fetch_work_identity_fn=lambda _d: ident,
                convergence_hook_fn=_failing_hook,
            )
            try:
                outcome = CycleOutcome(
                    exit_code=1,
                    summary={"status": "blocked", "promoted": False},
                    retry_class="blocked_transient",
                    blocker_kind="transient_replay_blocked",
                    retry_after_seconds=120,
                )
                action, delay = sup._decide_post_cycle(outcome, ident, post_tx=False)
                self.assertEqual(action, "backoff_transient:transient_replay_blocked")
                self.assertGreater(delay, 0.0)
                self.assertEqual(hook_calls, ["transient_replay_blocked"])
                # Isolate single-cycle partial_batch=True backoff/hook check from SameStateStallBreaker.
                sup._stall_breaker.reset()
                outcome_pb = CycleOutcome(
                    exit_code=1,
                    summary={"status": "blocked", "promoted": False, "partial_batch": True},
                    retry_class="blocked_transient",
                    blocker_kind="transient_replay_blocked",
                    retry_after_seconds=120,
                )
                act_pb, delay_pb = sup._decide_post_cycle(outcome_pb, ident, post_tx=False)
                self.assertEqual(act_pb, "backoff_transient:transient_replay_blocked")
                self.assertGreater(delay_pb, 0.0)
                self.assertEqual(hook_calls, ["transient_replay_blocked", "transient_replay_blocked"])
            finally:
                sup.close()

    def test_11_p0_p1_hardening_diff_fail_closed_escalate_idempotent_cross_window_and_ancestors(self) -> None:
        from release_train_convergence import BlockingAncestor, collect_blocking_ancestors_for_summary
        from release_train_selection_replay import prepare_staging_attested_batch
        from release_train_turbo import should_retry_immediately

        for rc in ("blocked_transient", "blocked_permanent"):
            self.assertFalse(
                should_retry_immediately(
                    CycleOutcome(
                        exit_code=1,
                        summary={"partial_batch": True},
                        retry_class=rc,
                        retry_after_seconds=120,
                        blocker_kind="transient_replay_blocked",
                    ),
                    has_tx_checkpoint=False,
                    remaining_eligible_prs=(101,),
                )
            )
        # accepted_prs alone without promoted=True or main advancement must NOT trigger immediate retry.
        self.assertFalse(
            should_retry_immediately(
                CycleOutcome(
                    exit_code=0,
                    summary={
                        "partial_batch": True,
                        "accepted_prs": [101],
                        "promoted": False,
                        "main_before": "a" * 40,
                        "main_after": "a" * 40,
                    },
                    retry_class="none",
                    retry_after_seconds=0,
                    blocker_kind="",
                ),
                has_tx_checkpoint=False,
                remaining_eligible_prs=(102,),
            )
        )

        with tempfile.TemporaryDirectory() as td:
            repo = _TestRepo(Path(td))
            a_sha = repo.commit("a.txt", "a\n", "feat: A (#3944)")
            from release_train_convergence import build_convergence_attestation_block
            att_block = build_convergence_attestation_block((a_sha,), reason="valid")
            b_sha = repo.commit("b.txt", "b\n", f"chore: attest (#4201)\n\n{att_block}")
            ejected_list = [{"number": 3944, "commit": a_sha, "reason": "missing_review_evidence", "transient": True}]
            bundled = prepare_staging_attested_batch(
                verified_integrated=[],
                raw_commit_shas=[a_sha, b_sha],
                already_replayed_shas=set(),
                run_audit_fn=lambda shas: (
                    [{
                        "pr_number": 4201,
                        "commit": {"sha": b_sha},
                        "pr_meta": {
                            "state": "MERGED",
                            "mergedAt": "2026-12-15T00:00:00Z",
                            "mergeCommit": {"oid": b_sha},
                            "body": f"aimba-retroactive-attestation: {a_sha}",
                        },
                    }] if b_sha in shas else [],
                    [],
                ),
                ejected=ejected_list,
                batch_state={},
                isolated_unverified=[{"pr_number": 3944, "commit": {"sha": a_sha}, "pr_meta": {"labels": []}}],
                repo_dir=td,
            )
            self.assertEqual([x["pr_number"] for x in bundled], [3944, 4201])
            self.assertEqual(ejected_list, [])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _TestRepo(root)
            ai_calls = []
            esc_calls = []
            anc = BlockingAncestor(
                sha="d" * 40, pr_number=3944, subject="bad sha",
                downstream_prs=(4120,), overlapping_files=("f.py",), labels=("release-ejected",),
            )
            res = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=str(root),
                blocking_ancestors=[anc],
                ai_eval_fn=lambda p: ai_calls.append(p) or '{"action":"revert","reason":"x"}',
                escalate_fn=lambda pr, sha, rsn: esc_calls.append((pr, sha, rsn)),
                inflight_pr_fn=lambda _r, _s: False,
                state_path=root / "state.json",
            )
            self.assertEqual(ai_calls, [])
            self.assertEqual(len(esc_calls), 1)
            self.assertEqual(res[0].status, "escalated")
            res2 = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=str(root),
                blocking_ancestors=[anc],
                ai_eval_fn=lambda p: ai_calls.append(p) or '{"action":"revert","reason":"x"}',
                escalate_fn=lambda pr, sha, rsn: esc_calls.append((pr, sha, rsn)),
                inflight_pr_fn=lambda _r, _s: False,
                state_path=root / "state.json",
            )
            self.assertEqual(len(esc_calls), 1)
            self.assertEqual(res2[0].status, "skipped_guardrail")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            main_sha = _git(root, "rev-parse", "HEAD")
            _git(root, "update-ref", "refs/remotes/origin/release/2026-12-15", main_sha)
            anc_sha = repo.commit("shared.py", "v1\n", "feat: ancestor (#3944)")
            dn_sha = repo.commit("shared.py", "v2\n", "feat: downstream (#4120)")
            _git(root, "update-ref", "refs/remotes/origin/release/2026-12-15", dn_sha)

            class _FakeGH:
                def get_pr_metadata_for_integration_audit(self, pr):
                    return {"labels": [{"name": "release-ejected"}]} if pr == 3944 else {"labels": []}

            payload, reasons = collect_blocking_ancestors_for_summary(
                _FakeGH(), "oahcom/AiMemoryBrainArchitecture", str(root), main_sha, "release/2026-12-15",
                [{"number": 4120, "commit": dn_sha, "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True}],
                resolve_pr_number_fn=lambda s: 3944 if s == anc_sha else (4120 if s == dn_sha else None),
            )
            self.assertEqual(len(payload), 1)
            self.assertEqual(payload[0]["sha"], anc_sha)
            self.assertEqual(payload[0]["downstream_prs"], [4120])
            self.assertEqual(reasons[dn_sha], "cherry_pick_blocked_by_missing_ancestor")

    def test_12_head_of_line_skip_and_ai_transient_failure_no_lockout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("a.txt", "a\n", "feat: A (#3944)")
            sha_b = repo.commit("b.txt", "b\n", "feat: B (#3945)")
            anc_a = BlockingAncestor(
                sha=sha_a, pr_number=3944, subject="feat: A (#3944)",
                downstream_prs=(4120,), overlapping_files=("a.txt",), labels=("release-ejected",),
            )
            anc_b = BlockingAncestor(
                sha=sha_b, pr_number=3945, subject="feat: B (#3945)",
                downstream_prs=(4121,), overlapping_files=("b.txt",), labels=("release-ejected",),
            )
            state_path = root / "hol_state.json"
            esc_calls: List[int] = []

            # 1) AI CLI transient empty response -> status=="failed", no escalation lockout
            res_empty = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                blocking_ancestors=[anc_a],
                base_ref=sha_a,
                ai_eval_fn=lambda _p: "",
                escalate_fn=lambda pr, _s, _r: esc_calls.append(int(pr or 0)),
                inflight_pr_fn=lambda _r, _s: False,
                state_path=state_path,
            )
            self.assertEqual(len(res_empty), 1)
            self.assertEqual(res_empty[0].status, "failed")
            self.assertEqual(res_empty[0].reason, "ai_eval_empty_response")
            self.assertEqual(esc_calls, [])

            # 2) Next cycle: A has inflight PR -> skipped_guardrail, must NOT block B when max_per_cycle=1
            res_hol = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                blocking_ancestors=[anc_a, anc_b],
                base_ref=sha_b,
                max_per_cycle=1,
                ai_eval_fn=lambda _p: '{"action":"attest","reason":"valid"}',
                open_pr_fn=lambda *_a: "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/9998",
                inflight_pr_fn=lambda _r, s: s == sha_a,
                state_path=state_path,
            )
            self.assertEqual([(r.target_pr, r.status) for r in res_hol], [(3944, "skipped_guardrail"), (3945, "pr_created")])


    def test_12_atomic_rollback_propagates_synthetic_ejections_to_fixed_point(self) -> None:
        from release_train_selection_replay import rollback_unpaired_replayed_commits

        def run_case(replayed: List[dict], initial_ejections: List[dict]) -> Tuple[List[int], List[int]]:
            initialized_batches: List[List[int]] = []

            def initialize(_branch: str, main_sha: str, items: List[dict], _run_git: object, **_kw: object):
                initialized_batches.append([int(item["pr_number"]) for item in items])
                return main_sha, list(items), []

            def run_git(args: Sequence[str]):
                return subprocess.CompletedProcess(["git", *args], 0, "", "")

            _base, final_replayed, final_ejections = rollback_unpaired_replayed_commits(
                "release-staging/test", "m" * 40, "i" * 40,
                replayed, initial_ejections, initialize, run_git, {},
            )
            return [int(item["pr_number"]) for item in final_replayed], [
                int(item["number"]) for item in final_ejections if isinstance(item.get("number"), int)
            ]

        # A1 and A2 both depend on B. Ejecting A1 must also remove B and A2.
        a2 = {"pr_number": 102, "attested_by_pr": 105, "commit": {"sha": "b" * 40}}
        b = {"pr_number": 105, "commit": {"sha": "c" * 40}}
        safe, ejected = run_case(
            [a2, b], [{"number": 101, "attested_by_pr": 105, "commit": "a" * 40}],
        )
        self.assertEqual(safe, [])
        self.assertEqual(set(ejected), {101, 102, 105})

        # A -> B -> C: if A fails, synthetic B ejection must propagate to C.
        b2 = {"pr_number": 205, "attested_by_pr": 210, "commit": {"sha": "d" * 40}}
        c = {"pr_number": 210, "commit": {"sha": "e" * 40}}
        safe_chain, ejected_chain = run_case(
            [b2, c], [{"number": 201, "attested_by_pr": 205, "commit": "f" * 40}],
        )
        self.assertEqual(safe_chain, [])
        self.assertEqual(set(ejected_chain), {201, 205, 210})

    def test_13_pr_create_race_never_deletes_shared_remote_branch(self) -> None:
        from unittest import mock
        from scripts.ci import _release_train_convergence_state as conv_state
        from scripts.ci import release_train_convergence_runner as runner

        with tempfile.TemporaryDirectory() as td:
            push = subprocess.CompletedProcess(["git", "push"], 0, "", "")
            create_failed = subprocess.CompletedProcess(["gh", "pr", "create"], 1, "", "already exists")
            existing = subprocess.CompletedProcess(
                ["gh", "pr", "list"], 0, '[{"url":"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/999"}]', "",
            )
            with mock.patch.object(conv_state, "_default_run_git", return_value=push) as git_run, mock.patch.object(
                conv_state.subprocess, "run", side_effect=[create_failed, existing],
            ) as gh_run:
                url = runner.default_open_convergence_pr(
                    "oahcom/AiMemoryBrainArchitecture", "release/2026-12-15",
                    "convergence/abc123", "test", "body", repo_dir=td,
                )
            self.assertEqual(url, "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/999")
            git_run.assert_called_once()
            self.assertNotIn("--delete", git_run.call_args.args[1])
            self.assertEqual(gh_run.call_count, 2)

    def test_15_default_state_path_uses_bare_mirror_git_common_dir(self) -> None:
        from scripts.ci.release_train_convergence_runner import _DEFAULT_STATE_FILENAME

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            work = root / "work"
            work.mkdir()
            repo = _TestRepo(work)
            sha = _git(work, "rev-parse", "HEAD")
            bare = root / "mirror.git"
            subprocess.run(["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True, text=True)
            escalations: List[int] = []
            ancestor = BlockingAncestor(
                sha=sha, pr_number=3944, subject="feat: blocked ancestor",
                downstream_prs=(4120,), overlapping_files=("base.txt",), labels=(),
            )
            results = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=str(bare),
                blocking_ancestors=[ancestor],
                base_ref=sha,
                ai_eval_fn=lambda _p: '{"action":"escalate","reason":"needs owner review"}',
                escalate_fn=lambda pr, _sha, _reason: escalations.append(int(pr or 0)),
                inflight_pr_fn=lambda _r, _s: False,
            )
            self.assertEqual([r.status for r in results], ["escalated"])
            self.assertEqual(escalations, [3944])
            self.assertTrue((bare / _DEFAULT_STATE_FILENAME).is_file())
            self.assertFalse((bare / ".git").exists())

    def test_15_hard_non_convergeable_label_skipped_before_ai(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("a.txt", "a\n", "feat: A (#3944)")
            sha_b = repo.commit("b.txt", "b\n", "feat: B (#3945)")
            anc_b = BlockingAncestor(
                sha=sha_b, pr_number=3945, subject="feat: B (#3945)",
                downstream_prs=(4121,), overlapping_files=("b.txt",), labels=("release-ejected",),
            )
            ai_called: List[str] = []
            hard_anc = BlockingAncestor(
                sha=sha_a, pr_number=3944, subject="feat: A (#3944)",
                downstream_prs=(4120,), overlapping_files=("a.txt",), labels=("owner-reject",),
            )
            res_hard = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                blocking_ancestors=[hard_anc, anc_b],
                base_ref=sha_b,
                max_per_cycle=1,
                ai_eval_fn=lambda p: ai_called.append(p) or '{"action":"attest","reason":"valid"}',
                open_pr_fn=lambda *_a: "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/9997",
                inflight_pr_fn=lambda _r, _s: False,
                state_path=root / "hard_state.json",
            )
            self.assertEqual(len(ai_called), 1)
            self.assertEqual([(r.target_pr, r.status, r.reason) for r in res_hard], [
                (3944, "skipped_guardrail", "hard_non_convergeable_label"),
                (3945, "pr_created", "valid"),
            ])

    def test_16_pre_ai_skip_escalated_and_default_hook_git_fetch(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("a.txt", "a\n", "feat: A (#3944)")
            state_path = root / "pre_skip.json"
            state_path.write_text(json.dumps({
                sha_a: {"attempts": 1, "last_status": "escalated", "updated_at": "2026-12-15T00:00:00Z"},
            }))
            ai_called: List[str] = []
            anc_a = BlockingAncestor(
                sha=sha_a, pr_number=3944, subject="feat: A (#3944)",
                downstream_prs=(4120,), overlapping_files=("a.txt",), labels=("release-ejected",),
            )
            res = run_transient_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_branch="release/2026-12-15",
                repo_dir=td,
                blocking_ancestors=[anc_a],
                ai_eval_fn=lambda p: ai_called.append(p) or '{"action":"attest","reason":"valid"}',
                inflight_pr_fn=lambda _r, _s: False,
                state_path=state_path,
            )
            self.assertEqual(ai_called, [])
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0].status, "skipped_guardrail")
            self.assertEqual(res[0].reason, "already_escalated")

            from types import SimpleNamespace
            bare = Path(td) / "origin.git"
            _git(root, "init", "--bare", str(bare))
            _git(root, "remote", "add", "origin", str(bare))
            _git(root, "branch", "-M", "main")
            _git(root, "push", "-u", "origin", "main")
            hook = build_default_turbo_convergence_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=td,
                ai_cmd="echo",
                state_path=state_path,
            )
            assert hook is not None
            out = hook(SimpleNamespace(summary={"blocking_ancestors": [anc_a]}), SimpleNamespace(today_branch="main"))
            self.assertEqual(out[0].reason, "already_escalated")
            with self.assertRaises(RuntimeError):
                hook(SimpleNamespace(summary={"blocking_ancestors": [anc_a]}), SimpleNamespace(today_branch="release/missing"))

    def test_17_transitive_abc_atomic_rollback(self) -> None:
        from types import SimpleNamespace
        from release_train_selection_replay import rollback_unpaired_replayed_commits

        item_a = {"pr_number": 101, "commit": {"sha": "a" * 40}, "attested_by_pr": 102}
        item_b = {"pr_number": 102, "commit": {"sha": "b" * 40}, "attested_by_pr": 103}
        item_c = {"pr_number": 103, "commit": {"sha": "c" * 40}}

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            main_sha = _git(root, "rev-parse", "HEAD")
            sha_a = repo.commit("a.txt", "A\\n", "feat: A (#101)")
            sha_b = repo.commit("b.txt", "B\\n", "feat: B (#102)")
            sha_c = repo.commit("c.txt", "C\\n", "feat: C (#103)")
            item_a = {"pr_number": 101, "commit": {"sha": sha_a}, "attested_by_pr": 102}
            item_b = {"pr_number": 102, "commit": {"sha": sha_b}, "attested_by_pr": 103}
            item_c = {"pr_number": 103, "commit": {"sha": sha_c}}

            def run_git(args):
                return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, check=False)

            init_passes = []
            def real_init(staging_branch, base_sha, safe_replayed, run_git_fn, **kwargs):
                self.assertIsNone(kwargs.get("integration_ref"))
                self.assertTrue(kwargs.get("has_unverified"))
                init_passes.append([x["pr_number"] for x in safe_replayed])
                reset = run_git_fn(["checkout", "-B", staging_branch, base_sha])
                self.assertEqual(reset.returncode, 0, reset.stderr)
                for item in safe_replayed:
                    pick = run_git_fn(["cherry-pick", item["commit"]["sha"]])
                    self.assertEqual(pick.returncode, 0, pick.stderr)
                return _git(root, "rev-parse", "HEAD"), list(safe_replayed), []

            base, replayed, ejections = rollback_unpaired_replayed_commits(
                "staging", main_sha, sha_c, [item_a, item_b],
                [{"number": 103, "commit": sha_c, "reason": "cherry_pick_conflict", "transient": True}],
                real_init, run_git,
                {"integration_ref": "origin/release/2026-12-15", "has_unverified": False},
            )
            self.assertEqual(base, main_sha)
            self.assertEqual(replayed, [])
            self.assertEqual([e["number"] for e in ejections], [103, 102, 101])
            self.assertEqual(init_passes, [])
            self.assertEqual(_git(root, "rev-parse", "staging"), main_sha)


    def test_18_default_hook_wires_gemini_resolver_and_evidence_gate(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        import json
        from scripts.ci import release_train_convergence_runner as runner

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            repo.commit("shared.txt", "base\n", "chore: shared base")
            sha_a = repo.commit("shared.txt", "base\nA\n", "feat: A (#7101)")
            base_sha = repo.commit("shared.txt", "base\nB\n", "feat: downstream (#7102)")
            _git(root, "branch", "release/2026-12-15", base_sha)
            bare = root / "origin.git"
            _git(root, "init", "--bare", str(bare))
            _git(root, "remote", "add", "origin", str(bare))
            _git(root, "push", "origin", "HEAD:refs/heads/main", "release/2026-12-15:refs/heads/release/2026-12-15")
            ancestor = BlockingAncestor(
                sha=sha_a, pr_number=7101, subject="feat: A (#7101)",
                downstream_prs=(7102,), overlapping_files=("shared.txt",), labels=("release-ejected",),
            )
            calls: List[Tuple[str, str, Sequence[str]]] = []

            def _resolver(rdir: str, sha: str, paths: Sequence[str], **_kwargs: Any) -> Tuple[str, str]:
                calls.append((rdir, sha, tuple(paths)))
                (Path(rdir) / "shared.txt").write_text("base\nB\npreserved downstream\n", encoding="utf-8")
                subprocess.run(["git", "add", "shared.txt"], cwd=rdir, check=True)
                return "resolved", "test Gemini adapter"

            outcome = SimpleNamespace(summary={"blocking_ancestors": [ancestor]})
            identity = SimpleNamespace(today_branch="release/2026-12-15")
            with mock.patch.object(runner, "call_convergence_ai_cmd", return_value='{"action":"revert","reason":"obsolete"}'), mock.patch.object(runner, "default_gemini_conflict_resolver", side_effect=_resolver), mock.patch.object(runner, "default_has_inflight_pr", return_value=False), mock.patch.object(runner, "default_open_convergence_pr", return_value="https://gh/pr/7103"):
                hook = build_default_turbo_convergence_hook(
                    repo="oahcom/aimba-release-train", repo_dir=td, ai_cmd="gemini",
                    state_path=root / "hook_state.json",
                    downstream_context_fn=lambda _repo, prs: (f"downstream PRs {list(prs)}", True),
                    ancestor_context_fn=lambda *_a, **_k: ("ancestor A evidence complete", True),
                )
                assert hook is not None
                results = hook(outcome, identity)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1], sha_a)
            self.assertEqual(calls[0][2], ("shared.txt",))
            self.assertEqual(results[0].status, "pr_created")
            self.assertTrue(results[0].conflict_resolved_by_ai)

            # Incomplete downstream evidence blocks revert before any git worktree mutation.
            blocked_state = root / "blocked_state.json"
            with mock.patch.object(runner, "default_has_inflight_pr", return_value=False):
                blocked = run_transient_convergence_hook(
                    repo="oahcom/aimba-release-train", release_branch="",
                    repo_dir=td, blocking_ancestors=[ancestor], base_ref=base_sha,
                    ai_eval_fn=lambda _p: '{"action":"revert","reason":"obsolete"}',
                    escalate_fn=lambda *_args: None, inflight_pr_fn=lambda *_args: False,
                    downstream_context_fn=lambda *_args: ("missing downstream evidence", False),
                    state_path=blocked_state,
                )
            self.assertEqual(blocked[0].status, "escalated")
            self.assertEqual(blocked[0].reason, "revert_blocked_incomplete_evidence")

    def test_19_bare_commit_escalation_is_recorded(self) -> None:
        import json
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            target = repo.commit("bare.txt", "bare\n", "chore: bare commit")
            ancestor = BlockingAncestor(
                sha=target, pr_number=None, subject="chore: bare commit",
                downstream_prs=(), overlapping_files=("bare.txt",), labels=("release-ejected",),
            )
            results = run_transient_convergence_hook(
                repo="oahcom/aimba-release-train", release_branch="", repo_dir=td,
                blocking_ancestors=[ancestor], base_ref=target,
                ai_eval_fn=lambda _p: '{"action":"escalate","reason":"bare commit requires owner"}',
                inflight_pr_fn=lambda *_args: False, state_path=root / "bare_state.json",
            )
            self.assertEqual(results[0].status, "escalated")
            self.assertIn("bare_commit_escalated", results[0].reason)
            state = json.loads((root / "bare_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state[target]["last_status"], "escalated")


    def test_20_default_downstream_context_is_bounded_and_truncation_blocks_revert(self) -> None:
        import json
        from types import SimpleNamespace
        from unittest import mock
        from scripts.ci import release_train_convergence_runner as runner

        view = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"number": 8123, "title": "Downstream feature", "state": "OPEN", "body": "Fixes #8124"}),
            stderr="",
        )
        diff = SimpleNamespace(returncode=0, stdout="diff --git a/file b/file\n+change\n", stderr="")
        with mock.patch.object(runner.subprocess, "run", side_effect=[view, diff]):
            evidence, complete = runner.default_downstream_context("oahcom/aimba-release-train", (8123,))
        self.assertTrue(complete)
        self.assertIn("Downstream feature", evidence)
        self.assertIn("8124", evidence)
        self.assertIn("diff --git", evidence)
        self.assertTrue(runner.default_downstream_context("oahcom/aimba-release-train", ())[1])
        long_view = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"number": 8123, "title": "Downstream feature", "state": "OPEN", "body": "x" * 4000}),
            stderr="",
        )
        long_diff = SimpleNamespace(returncode=0, stdout="d" * 3000, stderr="")
        with mock.patch.object(runner.subprocess, "run", side_effect=[long_view, long_diff]):
            _bounded_evidence, bounded_complete = runner.default_downstream_context("oahcom/aimba-release-train", (8123,))
        self.assertFalse(bounded_complete)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            target = repo.commit("large.txt", "large\n", "feat: large (#8125)")
            escalations = []
            result = execute_convergence_action(
                ConvergenceDecision("revert", target, 8125, "revert requires complete diff"),
                repo="oahcom/aimba-release-train", release_branch="", repo_dir=td,
                diff_truncated=True, revert_evidence_complete=True,
                escalate_fn=lambda *args: escalations.append(args),
                inflight_pr_fn=lambda *_args: False, state_path=root / "truncated_state.json",
            )
            self.assertEqual(result.status, "escalated")
            self.assertEqual(result.reason, "revert_blocked_incomplete_evidence")
            self.assertEqual(len(escalations), 1)


    def test_21_default_gemini_adapter_reuses_main_sync_contract(self) -> None:
        from unittest import mock
        import scripts.ci.release_train_main_sync as main_sync
        from scripts.ci import release_train_convergence_runner as runner

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            repo.commit("shared.txt", "base\n", "chore: shared base")
            target = repo.commit("shared.txt", "base\nA\n", "feat: A (#8126)")
            repo.commit("shared.txt", "base\nB\n", "feat: downstream (#8127)")
            conflict = subprocess.run(
                ["git", "revert", "--no-commit", target], cwd=td, capture_output=True, text=True,
            )
            self.assertNotEqual(conflict.returncode, 0)
            unmerged = subprocess.run(
                ["git", "diff", "--name-only", "--diff-filter=U"],
                cwd=td, capture_output=True, text=True, check=True,
            ).stdout.splitlines()
            captured = []

            def fake_resolver(ctx, *, eval_cmd, prompt_builder_fn):
                captured.append((ctx, eval_cmd, prompt_builder_fn(ctx)))
                return {"shared.txt": "base\nB\nresolved downstream\n"}

            with mock.patch.object(main_sync, "default_ai_conflict_resolver", side_effect=fake_resolver):
                status, detail = runner.default_gemini_conflict_resolver(
                    td, target, unmerged, repo="oahcom/aimba-release-train",
                    release_branch="release/2026-12-15", ai_cmd=["gemini", "--json"],
                )
            self.assertEqual(status, "resolved", detail)
            self.assertEqual(captured[0][1], "gemini --json")
            revert_prompt = captured[0][2]
            self.assertIn("revert target_sha", revert_prompt.lower())
            self.assertIn("introduced by ancestor a", revert_prompt.lower())
            self.assertIn(f"target_sha {target}", revert_prompt)
            self.assertIn("preserve all valid downstream pr changes", revert_prompt.lower())
            self.assertNotIn("never drop or revert", revert_prompt.lower())
            ctx = captured[0][0]
            self.assertEqual(ctx.repo, "oahcom/aimba-release-train")
            self.assertEqual(ctx.active_release_branch, "release/2026-12-15")
            self.assertEqual(ctx.main_sha, target)
            self.assertIn("shared.txt", ctx.conflict_files)
            self.assertTrue(ctx.release_sha)
            self.assertTrue(ctx.main_hotfix_diff)
            self.assertEqual(subprocess.run(
                ["git", "diff", "--name-only", "--diff-filter=U"], cwd=td,
                capture_output=True, text=True, check=True,
            ).stdout, "")

    def test_22_ancestor_evidence_missing_forces_revert_to_escalate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            target = repo.commit("target.txt", "A\n", "feat: ancestor A (#8130)")
            ancestor = BlockingAncestor(
                sha=target, pr_number=8130, subject="feat: ancestor A (#8130)",
                downstream_prs=(8131,), overlapping_files=("target.txt",), labels=(),
            )
            results = run_transient_convergence_hook(
                repo="oahcom/aimba-release-train", release_branch="release/2026-12-15",
                repo_dir=td, blocking_ancestors=[ancestor],
                ai_eval_fn=lambda _p: '{"action":"revert","reason":"obsolete"}',
                downstream_context_fn=lambda *_a: ("downstream complete", True),
                ancestor_context_fn=lambda *_a, **_k: ("ancestor evidence missing", False),
                inflight_pr_fn=lambda *_a: False,
                ejection_reasons_by_sha={target: "original ejection reason"},
                escalate_fn=lambda *_a: None, state_path=root / "ancestor_missing.json",
            )
            self.assertEqual(results[0].action, "escalate")
            self.assertEqual(results[0].status, "escalated")
            self.assertEqual(results[0].reason, "revert_blocked_incomplete_evidence")

    def test_25_malformed_context_callback_results_force_escalation(self) -> None:
        import json

        malformed_results = (
            ("string_bool", ("evidence", "false")),
            ("list_result", ["evidence", True]),
            ("none_result", None),
            ("three_tuple", ("evidence", True, "extra")),
        )
        for callback_name in ("downstream", "ancestor"):
            for case_name, malformed in malformed_results:
                with self.subTest(callback=callback_name, result=case_name), tempfile.TemporaryDirectory() as td:
                    root = Path(td)
                    repo = _TestRepo(root)
                    target = repo.commit("target.txt", "ancestor\n", "feat: callback contract (#8135)")
                    ancestor = BlockingAncestor(
                        sha=target, pr_number=8135, subject="feat: callback contract (#8135)",
                        downstream_prs=(8136,), overlapping_files=("target.txt",), labels=(),
                    )
                    escalations = []
                    callback = lambda *_args, **_kwargs: malformed
                    callback_args = (
                        {"downstream_context_fn": callback, "ancestor_context_fn": lambda *_a, **_k: ("complete", True)}
                        if callback_name == "downstream" else
                        {"downstream_context_fn": lambda *_a: ("complete", True), "ancestor_context_fn": callback}
                    )
                    before_sha = _git(root, "rev-parse", "HEAD")
                    ai_calls = []
                    results = run_transient_convergence_hook(
                        repo="oahcom/aimba-release-train", release_branch="release/2026-12-15",
                        repo_dir=td, blocking_ancestors=[ancestor],
                        ai_eval_fn=lambda prompt: ai_calls.append(prompt) or '{"action":"revert","reason":"obsolete"}',
                        inflight_pr_fn=lambda *_args: False,
                        escalate_fn=lambda *args: escalations.append(args),
                        state_path=root / "malformed_callback_state.json",
                        **callback_args,
                    )
                    self.assertEqual(len(results), 1)
                    self.assertEqual(results[0].action, "escalate")
                    self.assertEqual(results[0].status, "escalated")
                    self.assertIn("malformed", results[0].reason)
                    self.assertEqual(ai_calls, [])
                    self.assertEqual(len(escalations), 1)
                    self.assertEqual(_git(root, "rev-parse", "HEAD"), before_sha)
                    state = json.loads((root / "malformed_callback_state.json").read_text(encoding="utf-8"))
                    self.assertEqual(state[target]["last_status"], "escalated")

    def test_23_isolated_conflict_ejection_preserves_attested_by_pr(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            base = _git(root, "rev-parse", "HEAD")
            _git(root, "checkout", "-b", "main-side")
            _git(root, "config", "user.name", "test")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "checkout", "-b", "release-side", base)
            sha_b = repo.commit("base.txt", "downstream B\n", "feat: B (#8132)")
            _git(root, "checkout", "main-side")
            _git(root, "config", "user.name", "test")
            _git(root, "config", "user.email", "test@example.com")
            repo.commit("base.txt", "ancestor A\n", "feat: A (#8131)")
            main_sha = _git(root, "rev-parse", "HEAD")
            _git(root, "checkout", "release-side")

            def run_git(args):
                return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)

            item = {"pr_number": 8132, "attested_by_pr": 8131, "commit": {"sha": sha_b}}
            ejected = []
            _isolate_convergence_conflicts(main_sha, base, False, set(), [item], ejected, run_git)
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["attested_by_pr"], 8131)
            self.assertIsInstance(ejected[0]["attested_by_pr"], int)
            safe, atomic_ejections, rollback_needed = enforce_replayed_pair_atomicity(
                [{"pr_number": 8131, "commit": {"sha": main_sha}}], ejected,
            )
            self.assertTrue(rollback_needed)
            self.assertEqual(safe, [])
            self.assertEqual(atomic_ejections[0]["number"], 8131)
            self.assertIn("attested_pair_a_ejected_atomic_rollback", atomic_ejections[0]["reason"])
            self.assertEqual(_git(root, "rev-parse", "HEAD"), base)

    def test_24_revert_prompt_builder_has_revert_semantics_without_mocking(self) -> None:
        from scripts.ci.release_train_main_sync import ConflictContext, build_revert_conflict_resolution_prompt
        ctx = ConflictContext(
            repo="oahcom/aimba-release-train", active_release_branch="release/2026-12-15",
            main_sha="a" * 40, release_sha="b" * 40,
            conflict_files={"app.py": "downstream_change = True\n"},
            main_hotfix_diff="+ancestor_change = True\n",
        )
        prompt = build_revert_conflict_resolution_prompt(ctx)
        self.assertIn("target_sha " + "a" * 40, prompt)
        self.assertIn("completely remove/undo every change", prompt)
        self.assertIn("preserve all valid downstream pr changes", prompt.lower())
        self.assertNotIn("never drop or revert", prompt.lower())

    def test_25_turbo_logs_structured_convergence_hook_results(self) -> None:
        import contextlib, io
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ident = WorkIdentity("2026-12-15", "1" * 40, "release/2026-12-15", "2" * 40, (8135,))
            sup = TurboSupervisor(
                repo="oahcom/aimba-release-train", release_train_cmd=["true"],
                lock_file=str(root / "lock"), baseline_digest_path=root / "digest",
                fetch_work_identity_fn=lambda _d: ident,
                convergence_hook_fn=lambda *_a: [
                    SimpleNamespace(status="failed", reason="evidence unavailable"),
                    SimpleNamespace(status="escalated", reason="owner triage"),
                    SimpleNamespace(status="pr_created", reason="ok"),
                ],
            )
            outcome = CycleOutcome(1, {"status": "blocked"}, "blocked_transient", 120, "transient_replay_blocked")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                sup._decide_post_cycle(outcome, ident, post_tx=False)
            log = buf.getvalue()
            self.assertIn("event=convergence_hook_result", log)
            self.assertIn('"failed": 1', log)
            self.assertIn("evidence unavailable", log)

    def test_26_default_ancestor_evidence_collects_pr_issue_ejection_and_main_replacement(self) -> None:
        import json
        from types import SimpleNamespace
        from unittest import mock
        from scripts.ci.release_train_convergence_evidence import default_ancestor_context
        ancestor = BlockingAncestor(
            sha="a" * 40, pr_number=8140, subject="feat: ancestor (#8140)",
            downstream_prs=(8141,), overlapping_files=("x.py",), labels=("release-ejected",),
        )
        responses = [
            SimpleNamespace(returncode=0, stdout="a" * 40 + "\n", stderr=""),
            SimpleNamespace(returncode=0, stdout=json.dumps({"number": 8140, "title": "Ancestor A", "state": "CLOSED", "body": "Fixes #8142", "labels": [{"name": "release-ejected"}], "closingIssuesReferences": []}), stderr=""),
            SimpleNamespace(returncode=0, stdout=json.dumps({"number": 8142, "title": "Issue A", "state": "CLOSED"}), stderr=""),
            SimpleNamespace(returncode=0, stdout="b" * 40 + "\tfix: replacement for #8140\n", stderr=""),
            SimpleNamespace(returncode=0, stdout="x.py\n", stderr=""),
            SimpleNamespace(returncode=0, stdout="c" * 40 + "\tfix: replacement path\n", stderr=""),
        ]
        with mock.patch("scripts.ci.release_train_convergence_evidence.subprocess.run", side_effect=responses) as mock_run:
            evidence, complete = default_ancestor_context(
                "oahcom/aimba-release-train", ancestor, ejection_reason="merge conflict", repo_dir="/tmp",
            )
        self.assertTrue(complete)
        grep_calls = [c.args[0] for c in mock_run.call_args_list if "--grep" in c.args[0]]
        self.assertEqual(len(grep_calls), 1)
        self.assertIn("#8140", grep_calls[0])
        self.assertIn("#8142", grep_calls[0])
        self.assertIn("Ancestor PR #8140", evidence)
        self.assertIn("#8142: state=CLOSED", evidence)
        self.assertIn("merge conflict", evidence)
        self.assertIn("replacement for #8140", evidence)
        self.assertIn("replacement path", evidence)

    def test_27_strict_ancestor_schema_nested_state_validation_and_safe_scan_error(self) -> None:
        import json
        from types import SimpleNamespace
        from unittest import mock
        from scripts.ci.release_train_convergence_evidence import default_ancestor_context
        from scripts.ci.release_train_convergence_runner import ConvergenceStateError, _load_attempt_state

        ancestor = BlockingAncestor(
            sha="a" * 40, pr_number=8140, subject="feat: ancestor (#8140)",
            downstream_prs=(8141,), overlapping_files=("x.py",), labels=("release-ejected",),
        )
        # Missing closingIssuesReferences must fail closed (complete=False)
        missing_closing = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"number": 8140, "title": "A", "state": "CLOSED", "body": "", "labels": []}),
            stderr="",
        )
        with mock.patch("scripts.ci.release_train_convergence_evidence.subprocess.run", side_effect=[
            SimpleNamespace(returncode=0, stdout="a" * 40 + "\n", stderr=""), missing_closing,
        ]):
            _, complete = default_ancestor_context("oahcom/aimba-release-train", ancestor, ejection_reason="conflict", repo_dir="/tmp")
        self.assertFalse(complete)

        # labels=None must fail closed (complete=False)
        null_labels = SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"number": 8140, "title": "A", "state": "CLOSED", "body": "", "labels": None, "closingIssuesReferences": []}),
            stderr="",
        )
        with mock.patch("scripts.ci.release_train_convergence_evidence.subprocess.run", side_effect=[
            SimpleNamespace(returncode=0, stdout="a" * 40 + "\n", stderr=""), null_labels,
        ]):
            _, complete_null = default_ancestor_context("oahcom/aimba-release-train", ancestor, ejection_reason="conflict", repo_dir="/tmp")
        self.assertFalse(complete_null)

        with mock.patch("scripts.ci.release_train_convergence_evidence.subprocess.run", return_value=SimpleNamespace(
            returncode=128, stdout="", stderr="fatal: Needed a single revision",
        )):
            evidence, missing_main_complete = default_ancestor_context(
                "oahcom/aimba-release-train", ancestor, ejection_reason="conflict", repo_dir="/tmp",
            )
        self.assertFalse(missing_main_complete)
        self.assertIn("origin/main ref unavailable", evidence)

        # Nested attempt state corruption must raise ConvergenceStateError
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "state.json"
            for bad_payload in (
                {"a" * 40: ["not", "a", "dict"]},
                {"a" * 40: {"attempts": True, "last_status": "failed"}},
                {"a" * 40: {"attempts": -1, "last_status": "failed"}},
                {"a" * 40: {"attempts": 1, "last_status": 123}},
            ):
                p.write_text(json.dumps(bad_payload), encoding="utf-8")
                with self.assertRaises(ConvergenceStateError):
                    _load_attempt_state(p)


    def test_28_real_git_main_path_history_finds_replacement_without_pr_number(self) -> None:
        import json
        from unittest import mock
        from scripts.ci import release_train_convergence_evidence as evidence_module

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            ancestor_sha = repo.commit("src/feature.py", "original\n", "feat: ancestor without PR number")
            repo.commit("src/feature.py", "replacement\n", "fix: replacement implementation without references")
            bare = root / "origin.git"
            _git(root, "init", "--bare", str(bare))
            _git(root, "remote", "add", "origin", str(bare))
            _git(root, "push", "origin", "HEAD:refs/heads/main")
            _git(root, "fetch", "origin", "+refs/heads/main:refs/remotes/origin/main")
            ancestor = BlockingAncestor(
                sha=ancestor_sha, pr_number=8140, subject="feat: ancestor without PR number",
                downstream_prs=(), overlapping_files=("src/feature.py",), labels=("release-ejected",),
            )
            metadata = {
                "number": 8140, "title": "Ancestor A", "state": "CLOSED", "body": "",
                "labels": [], "closingIssuesReferences": [],
            }
            real_run = subprocess.run

            def _run(args, *positional, **kwargs):
                if args and args[0] == "gh":
                    return subprocess.CompletedProcess(args, 0, json.dumps(metadata), "")
                return real_run(args, *positional, **kwargs)

            with mock.patch.object(evidence_module.subprocess, "run", side_effect=_run):
                text, complete = evidence_module.default_ancestor_context(
                    "oahcom/aimba-release-train", ancestor,
                    ejection_reason="release replay conflict", repo_dir=str(root),
                )
            self.assertTrue(complete)
            self.assertIn("fix: replacement implementation without references", text)
            self.assertIn("changed-path:", text)

    def test_24_scan_incomplete_fails_closed_before_ai(self) -> None:
        ai_called: list[str] = []
        anc = BlockingAncestor(
            sha="a" * 40, pr_number=101, subject="feat: A", downstream_prs=(102,),
            overlapping_files=("a.py",), labels=("release-ejected",),
        )
        res = run_transient_convergence_hook(
            repo="oahcom/aimba-release-train",
            release_branch="release/2026-12-15",
            repo_dir=".",
            blocking_ancestors=[anc],
            ai_eval_fn=lambda p: ai_called.append(p) or '{"action":"attest","reason":"ok"}',
            ejection_reasons_by_sha={"scan_incomplete:pr_metadata:" + ("a" * 40): "api error"},
        )
        self.assertEqual(ai_called, [])
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].status, "skipped_guardrail")
        self.assertEqual(res[0].reason, "ancestor_scan_incomplete")

    def test_25_historical_release_ejected_label_satisfies_ejection_reason(self) -> None:
        from unittest import mock
        import json
        from scripts.ci import release_train_convergence_evidence as evidence_module

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("a.txt", "A\n", "feat: A (#501)")
            _git(root, "update-ref", "refs/remotes/origin/main", sha_a)
            ancestor = BlockingAncestor(
                sha=sha_a, pr_number=501, subject="feat: A (#501)",
                downstream_prs=(502,), overlapping_files=("a.txt",), labels=("release-ejected",),
            )
            metadata = {
                "number": 501, "title": "feat: A", "state": "MERGED", "body": "body",
                "labels": [{"name": "release-ejected"}], "closingIssuesReferences": [],
            }
            real_run = subprocess.run

            def _run(args, *positional, **kwargs):
                if args and args[0] == "gh":
                    return subprocess.CompletedProcess(args, 0, json.dumps(metadata), "")
                return real_run(args, *positional, **kwargs)

            with mock.patch.object(evidence_module.subprocess, "run", side_effect=_run):
                text, complete = evidence_module.default_ancestor_context(
                    "oahcom/aimba-release-train", ancestor, ejection_reason="", repo_dir=str(root),
                )
            self.assertTrue(complete)
            self.assertIn("historical release-ejected label", text)

    def test_26_replay_promotion_preserves_topological_order(self) -> None:
        from release_train_convergence import build_convergence_attestation_block
        from release_train_selection_replay import prepare_staging_attested_batch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("a.txt", "A\n", "feat: A (#601)")
            sha_d = repo.commit("d.txt", "D\n", "feat: D (#602)")
            att = build_convergence_attestation_block([sha_a], reason="preserve A")
            sha_b = repo.commit("b.txt", "B\n", f"chore(convergence): attest A (#603)\n\n{att}")
            verified = [
                {"pr_number": 602, "commit": {"sha": sha_d}},
                {
                    "pr_number": 603,
                    "commit": {"sha": sha_b},
                    "pr_meta": {
                        "state": "MERGED",
                        "mergedAt": "2026-12-15T00:00:00Z",
                        "mergeCommit": {"oid": sha_b},
                        "body": att,
                        "labels": [],
                        "comments": [],
                    },
                },
            ]
            isolated = [{"pr_number": 601, "commit": {"sha": sha_a}, "pr_meta": {"labels": [{"name": "release-ejected"}], "comments": []}}]
            ejected = [{"number": 601, "commit": sha_a, "reason": "release_ejected"}]
            bundled = prepare_staging_attested_batch(
                verified,
                [sha_a, sha_d, sha_b],
                set(),
                lambda _shas: ([], []),
                ejected,
                None,
                isolated_unverified=isolated,
                repo_dir=str(root),
            )
            self.assertEqual([item["pr_number"] for item in bundled], [601, 602, 603])
            self.assertEqual(ejected, [])

    def test_27_isolated_worktree_cleans_up_local_convergence_branch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("a.txt", "A\n", "feat: A (#701)")
            decision = ConvergenceDecision(
                action="attest", target_sha=sha_a, target_pr=701,
                reason="valid commit", attested_commits=(sha_a,),
            )
            res = execute_convergence_action(
                decision,
                repo="oahcom/aimba-release-train",
                release_branch="main",
                repo_dir=str(root),
                base_ref="HEAD",
                open_pr_fn=lambda *_args: "https://example.invalid/pr/1",
                state_path=root / "state.json",
                cleanup_branch=True,
            )
            self.assertEqual(res.status, "pr_created")
            branches = _git(root, "branch", "--list", res.branch_name)
            self.assertEqual(branches.strip(), "")

    def test_28_top_up_replayed_slots_rolls_back_unpaired_attested_commit_in_real_git(self) -> None:
        from scripts.ci.release_train_integration import initialize_staging_branch
        from scripts.ci.release_train_selection import _initialize_and_top_up_staging_branch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            base_sha = repo.commit("shared.txt", "base\n", "chore: base")
            _git(root, "branch", "release/2026-12-16", base_sha)
            _git(root, "checkout", "release/2026-12-16")
            sha_c0 = repo.commit("c0.txt", "C0\n", "feat: C0 (#801)")
            sha_c1 = repo.commit("shared.txt", "release-c1\n", "feat: C1 (#802)")
            sha_a2 = repo.commit("a2.txt", "A2\n", "feat: A2 (#803)")
            sha_b2 = repo.commit("shared.txt", "release-b2\n", "chore(convergence): attest A2 (#804)")
            sha_c3 = repo.commit("c3.txt", "C3\n", "feat: C3 (#805)")
            integration_ref = _git(root, "rev-parse", "HEAD")

            _git(root, "checkout", "-B", "main", base_sha)
            main_sha = repo.commit("shared.txt", "main-diverge\n", "chore: main diverge")

            item_c0 = {"pr_number": 801, "pr_meta": {"number": 801}, "commit": {"sha": sha_c0, "subject": "feat: C0 (#801)"}}
            item_c1 = {"pr_number": 802, "pr_meta": {"number": 802}, "commit": {"sha": sha_c1, "subject": "feat: C1 (#802)"}}
            item_a2 = {"pr_number": 803, "pr_meta": {"number": 803}, "commit": {"sha": sha_a2, "subject": "feat: A2 (#803)"}, "attested_by_pr": 804}
            item_b2 = {"pr_number": 804, "pr_meta": {"number": 804}, "commit": {"sha": sha_b2, "subject": "chore(convergence): attest A2 (#804)"}}
            item_c3 = {"pr_number": 805, "pr_meta": {"number": 805}, "commit": {"sha": sha_c3, "subject": "feat: C3 (#805)"}}
            by_sha = {sha_a2: item_a2, sha_b2: item_b2, sha_c3: item_c3}

            audit_chunks = []
            def run_audit_fn(shas):
                audit_chunks.append(list(shas))
                return [by_sha[s] for s in shas if s in by_sha], []

            ejected = []
            batch_state = {}
            integration_base_sha, replayed, replay_ejections = _initialize_and_top_up_staging_branch(
                gh=object(),
                tmpdir=str(root),
                main_sha=main_sha,
                today_branch="release/2026-12-16",
                staging_branch="staging-topup-test",
                integration_ref=integration_ref,
                cut_sha=None,
                partial_batch=False,
                raw_commit_shas=[sha_c0, sha_c1, sha_a2, sha_b2, sha_c3],
                already_replayed_shas=set(),
                commit_shas=[sha_c0, sha_c1],
                commit_shas_count=2,
                verified_integrated=[item_c0, item_c1],
                unverified_integrated=[],
                isolated_unverified=[],
                effective_max=3,
                isolate_unverified=True,
                ejected=ejected,
                batch_state=batch_state,
                run_audit_fn=run_audit_fn,
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_args, **_kwargs: None,
            )

            self.assertEqual([item["pr_number"] for item in replayed], [801, 805])
            ejected_nums = [e.get("number") for e in replay_ejections]
            self.assertIn(802, ejected_nums)
            self.assertIn(804, ejected_nums)
            self.assertIn(803, ejected_nums)
            self.assertTrue(
                any(
                    e.get("number") == 803
                    and "attested_pair_ejected_atomic_rollback:#804" in str(e.get("reason") or "")
                    for e in replay_ejections
                )
            )
            staging_head = _git(root, "rev-parse", "staging-topup-test")
            self.assertEqual(integration_base_sha, staging_head)
            tree_files = set(_git(root, "ls-tree", "-r", "--name-only", "staging-topup-test").splitlines())
            self.assertIn("c0.txt", tree_files)
            self.assertIn("c3.txt", tree_files)
            self.assertNotIn("a2.txt", tree_files)
            self.assertEqual(batch_state.get("selected_commits"), 2)
            self.assertEqual(audit_chunks, [[sha_a2, sha_b2], [sha_c3]])

    def test_29_prepare_staging_attested_batch_restores_topological_order_across_windows(self) -> None:
        from release_train_selection_replay import prepare_staging_attested_batch

        sha_a1, sha_a2, sha_b1, sha_b2 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        sha_x1, sha_x2 = "e" * 40, "f" * 40
        verified = [
            {"pr_number": 901, "commit": {"sha": sha_a1}, "attested_by_pr": 904},
            {"pr_number": 902, "commit": {"sha": sha_a2}, "attested_by_pr": 903},
            {"pr_number": 990, "commit": {"sha": sha_x1}},
            {"pr_number": 991, "commit": {"sha": sha_x2}},
        ]
        tail_verified = [
            {"pr_number": 903, "commit": {"sha": sha_b1}},
            {"pr_number": 904, "commit": {"sha": sha_b2}},
        ]
        bundled = prepare_staging_attested_batch(
            verified,
            [sha_a1, sha_a2, sha_b1, sha_b2],
            set(),
            lambda _shas: (tail_verified, []),
            [],
            None,
        )
        self.assertEqual([item["pr_number"] for item in bundled], [901, 902, 903, 904, 990, 991])

    def test_30_turbo_main_prefers_convergence_repo_dir_over_git_reference_repo(self) -> None:
        import os
        from unittest import mock
        from scripts.ci import release_train_turbo as turbo

        captured = {}
        def fake_build_hook(**kwargs):
            captured.update(kwargs)
            return None

        class _DummySup:
            def __init__(self, **_kwargs):
                self._stop_requested = False
            def run_forever(self, **_kwargs):
                return 0
            def close(self):
                return None

        with mock.patch.dict(
            os.environ,
            {
                "AIMBA_CONVERGENCE_REPO_DIR": "/tmp/conv-repo-priority",
                "AIMBA_GIT_REFERENCE_REPO": "/tmp/git-ref-fallback",
            },
            clear=False,
        ), mock.patch.object(turbo, "build_default_turbo_convergence_hook", side_effect=fake_build_hook), \
            mock.patch.object(turbo, "TurboSupervisor", _DummySup):
            rc = turbo.main(["--repo", "oahcom/aimba-release-train", "--max-cycles", "1"])
        self.assertEqual(rc, 0)
        self.assertEqual(captured.get("repo_dir"), "/tmp/conv-repo-priority")

    def test_31_convergence_state_normalizes_sha_keys_case_and_whitespace(self) -> None:
        import json
        from scripts.ci.release_train_convergence_runner import _precheck_ancestor_guardrails
        from scripts.ci._release_train_convergence_state import _load_attempt_state, _record_attempt

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_path = root / "state.json"
            sha_lower = "abcdef0123456789abcdef0123456789abcdef01"
            sha_upper_padded = f"  {sha_lower.upper()}  "
            state_path.write_text(
                json.dumps({sha_upper_padded: {"attempts": 1, "last_status": "failed", "pr_url": ""}}),
                encoding="utf-8",
            )
            loaded = _load_attempt_state(state_path)
            self.assertEqual(list(loaded.keys()), [sha_lower])
            self.assertEqual(loaded[sha_lower]["attempts"], 1)

            count = _record_attempt(state_path, sha_upper_padded, status="escalated")
            self.assertEqual(count, 2)
            raw_disk = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(list(raw_disk.keys()), [sha_lower])
            self.assertEqual(raw_disk[sha_lower]["attempts"], 2)

            anc_upper = BlockingAncestor(
                sha=sha_upper_padded,
                pr_number=999,
                subject="feat: upper",
                downstream_prs=(1000,),
                overlapping_files=("a.py",),
            )
            skipped = _precheck_ancestor_guardrails(
                "oahcom/aimba-release-train", anc_upper, state_path, lambda _r, _s: False,
            )
            self.assertIsNotNone(skipped)
            assert skipped is not None
            self.assertEqual(skipped.reason, "already_escalated")

            decision = ConvergenceDecision(action="escalate", target_sha=sha_upper_padded, target_pr=999, reason="test")
            res = execute_convergence_action(
                decision,
                repo="oahcom/aimba-release-train",
                release_branch="release/2026-12-16",
                repo_dir=str(root),
                state_path=state_path,
            )
            self.assertEqual(res.status, "skipped_guardrail")
            self.assertEqual(res.reason, "already_escalated")

    def test_32_worktree_cleanup_fault_injection_fail_closed_and_retry_recovery(self) -> None:
        import json
        import shutil
        from scripts.ci._release_train_convergence_git import _default_run_git

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            sha_a = repo.commit("fault.txt", "v1\n", "feat: fault test (#9101)")
            dec = ConvergenceDecision(
                action="attest", target_sha=sha_a, target_pr=9101,
                reason="valid commit", attested_commits=(sha_a,),
            )
            state_path = root / "fault_state.json"

            # Case A: `worktree remove --force` fails -> fallback rmtree + prune + branch -D recovers cleanly
            recorded_cmds: List[Tuple[str, ...]] = []
            created_wt_dirs: List[str] = []

            def _recoverable_fault_git(rdir: str, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                recorded_cmds.append(tuple(args))
                if len(args) >= 4 and args[0] == "worktree" and args[1] == "add":
                    created_wt_dirs.append(str(args[3]))
                if len(args) >= 3 and args[0] == "worktree" and args[1] == "remove":
                    return subprocess.CompletedProcess(["git", *args], 1, "", "simulated worktree lock")
                return _default_run_git(rdir, args)

            res_rec = execute_convergence_action(
                dec, repo="oahcom/aimba-release-train", release_branch="main",
                repo_dir=str(root), base_ref="HEAD", git_fn=_recoverable_fault_git,
                open_pr_fn=lambda *_a: "https://example.invalid/pr/9101",
                state_path=state_path, max_attempts=4, cleanup_branch=True,
            )
            self.assertEqual(res_rec.status, "pr_created", res_rec.reason)
            self.assertTrue(any(c[:2] == ("worktree", "prune") for c in recorded_cmds))
            self.assertTrue(created_wt_dirs)
            self.assertFalse(Path(created_wt_dirs[-1]).exists())
            self.assertEqual(_git(root, "branch", "--list", res_rec.branch_name).strip(), "")
            wt_list = _git(root, "worktree", "list", "--porcelain")
            self.assertNotIn(Path(created_wt_dirs[-1]).name, wt_list)

            # Case B: Both `worktree remove` and `worktree prune` fail -> Fail-Closed, never silent success
            def _hard_fail_git(rdir: str, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                if len(args) >= 2 and args[0] == "worktree" and args[1] in ("remove", "prune"):
                    return subprocess.CompletedProcess(["git", *args], 1, "", f"simulated {args[1]} failure")
                return _default_run_git(rdir, args)

            res_fail = execute_convergence_action(
                dec, repo="oahcom/aimba-release-train", release_branch="main",
                repo_dir=str(root), base_ref="HEAD", git_fn=_hard_fail_git,
                open_pr_fn=lambda *_a: "https://example.invalid/pr/9102",
                state_path=state_path, max_attempts=4, cleanup_branch=True,
            )
            self.assertEqual(res_fail.status, "failed")
            self.assertIn("worktree_cleanup_failed", res_fail.reason)
            disk_state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(disk_state[sha_a]["last_status"], "failed")

            # Next retry with real git on same target_sha self-heals via entry prune and succeeds
            res_retry = execute_convergence_action(
                dec, repo="oahcom/aimba-release-train", release_branch="main",
                repo_dir=str(root), base_ref="HEAD",
                open_pr_fn=lambda *_a: "https://example.invalid/pr/9103",
                state_path=state_path, max_attempts=4, cleanup_branch=True,
            )
            self.assertEqual(res_retry.status, "pr_created", res_retry.reason)
            self.assertEqual(_git(root, "branch", "--list", res_retry.branch_name).strip(), "")

            # Case C: Simulate SIGKILL crash leaving dangling .git/worktrees metadata locking the branch
            expected_branch = f"chore/converge-attest-{sha_a[:10]}"
            stale_wt = root / "stale_crashed_wt"
            _git(root, "worktree", "add", "-b", expected_branch, str(stale_wt), "HEAD")
            shutil.rmtree(stale_wt)
            locked_del = subprocess.run(
                ["git", "branch", "-D", expected_branch], cwd=root, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(locked_del.returncode, 0)
            res_healed = execute_convergence_action(
                dec, repo="oahcom/aimba-release-train", release_branch="main",
                repo_dir=str(root), base_ref="HEAD",
                open_pr_fn=lambda *_a: "https://example.invalid/pr/9104",
                state_path=state_path, max_attempts=5, cleanup_branch=True,
            )
            self.assertEqual(res_healed.status, "pr_created", res_healed.reason)
            self.assertEqual(_git(root, "branch", "--list", expected_branch).strip(), "")

    def test_33_sha_case_normalization_and_state_dir_fsync(self) -> None:
        import errno
        import json
        import os
        from unittest import mock
        from scripts.ci import _release_train_convergence_state as conv_state

        sha_lower = "abcdef0123456789abcdef0123456789abcdef01"
        sha_upper_padded = f"  {sha_lower.upper()}  "
        gh_resp = subprocess.CompletedProcess(
            ["gh", "pr", "list"], 0,
            json.dumps([{"number": 42, "headRefName": f"chore/converge-attest-{sha_lower[:10]}"}]),
            "",
        )
        with mock.patch.object(conv_state.subprocess, "run", return_value=gh_resp) as mock_run:
            self.assertTrue(default_has_inflight_pr("oahcom/aimba-release-train", sha_upper_padded))
        self.assertIn(sha_lower[:10], mock_run.call_args.args[0])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            real_sha = repo.commit("norm.txt", "n\n", "feat: norm (#9201)")
            dec_upper = ConvergenceDecision(
                action="attest", target_sha=f"  {real_sha.upper()}  ", target_pr=9201,
                reason="valid", attested_commits=(real_sha,),
            )
            res = execute_convergence_action(
                dec_upper, repo="oahcom/aimba-release-train", release_branch="main",
                repo_dir=str(root), base_ref="HEAD",
                open_pr_fn=lambda *_a: "https://example.invalid/pr/9201",
                state_path=root / "norm_state.json", cleanup_branch=True,
            )
            self.assertEqual(res.status, "pr_created", res.reason)
            self.assertEqual(res.branch_name, f"chore/converge-attest-{real_sha[:10]}")

            # Parent directory fsync tolerates EINVAL without failing atomic state save
            real_fsync = os.fsync
            fsync_calls: List[int] = []

            def _fsync_spy(fd: int) -> None:
                fsync_calls.append(fd)
                if len(fsync_calls) >= 2:
                    raise OSError(errno.EINVAL, "Invalid argument")
                real_fsync(fd)

            with mock.patch.object(conv_state.os, "fsync", side_effect=_fsync_spy):
                conv_state._save_attempt_state_atomic(root / "fsync_state.json", {real_sha: {"attempts": 1}})
            self.assertGreaterEqual(len(fsync_calls), 2)
            self.assertTrue((root / "fsync_state.json").is_file())

    def test_34_top_up_replayed_slots_rolls_back_when_attestor_unverified_and_more_verified_empty(self) -> None:
        from scripts.ci.release_train_integration import initialize_staging_branch
        from scripts.ci.release_train_selection import _initialize_and_top_up_staging_branch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _TestRepo(root)
            base_sha = repo.commit("shared.txt", "base\n", "chore: base")
            _git(root, "branch", "release/2026-12-16", base_sha)
            _git(root, "checkout", "release/2026-12-16")
            sha_c0 = repo.commit("c0.txt", "C0\n", "feat: C0 (#811)")
            sha_c1 = repo.commit("shared.txt", "release-c1\n", "feat: C1 (#812)")
            sha_a = repo.commit("a.txt", "A\n", "feat: A (#813)")
            sha_c2 = repo.commit("shared.txt", "release-c2\n", "feat: C2 (#814)")
            sha_b = repo.commit("b.txt", "B\n", "chore(convergence): attest A (#815)")
            integration_ref = _git(root, "rev-parse", "HEAD")

            _git(root, "checkout", "-B", "main", base_sha)
            main_sha = repo.commit("shared.txt", "main-diverge\n", "chore: main diverge")

            item_c0 = {"pr_number": 811, "pr_meta": {"number": 811}, "commit": {"sha": sha_c0, "subject": "feat: C0 (#811)"}}
            item_c1 = {"pr_number": 812, "pr_meta": {"number": 812}, "commit": {"sha": sha_c1, "subject": "feat: C1 (#812)"}}
            item_a = {"pr_number": 813, "pr_meta": {"number": 813}, "commit": {"sha": sha_a, "subject": "feat: A (#813)"}, "attested_by_pr": 815}
            item_c2 = {"pr_number": 814, "pr_meta": {"number": 814}, "commit": {"sha": sha_c2, "subject": "feat: C2 (#814)"}}
            unverified_b = {
                "pr_number": 815,
                "pr_meta": {"number": 815},
                "commit": {"sha": sha_b, "subject": "chore(convergence): attest A (#815)"},
                "reason": "missing_attestation_evidence",
            }
            verified_by_sha = {sha_a: item_a, sha_c2: item_c2}

            audit_chunks = []

            def run_audit_fn(shas):
                audit_chunks.append(list(shas))
                verified = [verified_by_sha[s] for s in shas if s in verified_by_sha]
                unverified = [unverified_b] if sha_b in shas else []
                return verified, unverified

            ejected = []
            batch_state = {}
            integration_base_sha, replayed, replay_ejections = _initialize_and_top_up_staging_branch(
                gh=object(),
                tmpdir=str(root),
                main_sha=main_sha,
                today_branch="release/2026-12-16",
                staging_branch="staging-topup-unverified-test",
                integration_ref=integration_ref,
                cut_sha=None,
                partial_batch=False,
                raw_commit_shas=[sha_c0, sha_c1, sha_a, sha_c2, sha_b],
                already_replayed_shas=set(),
                commit_shas=[sha_c0, sha_c1],
                commit_shas_count=2,
                verified_integrated=[item_c0, item_c1],
                unverified_integrated=[],
                isolated_unverified=[],
                effective_max=3,
                isolate_unverified=True,
                ejected=ejected,
                batch_state=batch_state,
                run_audit_fn=run_audit_fn,
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_args, **_kwargs: None,
            )

            self.assertEqual([item["pr_number"] for item in replayed], [811])
            ejected_nums = [e.get("number") for e in replay_ejections]
            self.assertIn(812, ejected_nums)
            # P1-2: item_a (#813) has attested_by_pr=815 which is outside the top-up chunk,
            # so top-up stops/defers cleanly instead of replaying a half-pair and falsely ejecting it.
            self.assertNotIn(813, ejected_nums)
            staging_head = _git(root, "rev-parse", "staging-topup-unverified-test")
            self.assertEqual(integration_base_sha, staging_head)
            tree_files = set(_git(root, "ls-tree", "-r", "--name-only", "staging-topup-unverified-test").splitlines())
            self.assertIn("c0.txt", tree_files)
            self.assertNotIn("a.txt", tree_files)
            self.assertNotIn("b.txt", tree_files)
            self.assertEqual(audit_chunks, [[sha_a, sha_c2]])
            self.assertEqual(batch_state.get("selected_commits"), 1)
            self.assertTrue(batch_state.get("partial_batch"))


if __name__ == "__main__":
    unittest.main()
