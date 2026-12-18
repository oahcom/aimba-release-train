"""Regression tests for Round-1 hardening of decoupled promotion split (P1-1, P1-2, P2-1..P2-3)."""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.ci.release_train as release_train  # noqa: E402
from scripts.ci.release_train_promotion_entry import (  # noqa: E402
    promote_approved_candidates,
    run_decoupled_promotion_with_owner_gate,
)
from scripts.ci.release_train_promotion_split import PromotionCandidate  # noqa: E402
from scripts.ci.release_train_selection import CandidatePR, REQUIRED_CHECKS  # noqa: E402
from scripts.ci.test_release_train_promotion_split import (  # noqa: E402
    PromotionSplitIntegrationTests as _SplitBase,
    _make_review_verifier,
    promote_decoupled_batch as _promote_decoupled_batch,
)


def _make_candidate_pr(
    pr_number: int,
    head_sha: str,
    *,
    base_branch: str = "main",
    comments: Sequence[str] = ("APPROVE",),
) -> CandidatePR:
    return CandidatePR(
        number=pr_number,
        title=f"PR #{pr_number}",
        head_sha=head_sha,
        created_at="2026-12-09T02:00:00Z",
        is_draft=False,
        labels=[],
        checks={k: "success" for k in REQUIRED_CHECKS},
        comments=list(comments),
        base_branch=base_branch,
    )


class ReleaseTrainPromotionSplitHardeningTests(unittest.TestCase):
    """Hardening regressions built on real local bare/working Git repositories."""

    setUp = _SplitBase.setUp
    tearDown = _SplitBase.tearDown
    _make_candidate_commit = _SplitBase._make_candidate_commit
    _remote_ref = _SplitBase._remote_ref

    def test_p1_1a_open_pr_based_on_today_branch_excludes_unpromoted_today_commits(self) -> None:
        # today_branch has an unpromoted integrated commit that must NOT be smuggled onto main
        self.git.run("checkout", "-B", self.today, self.base)
        unpromoted_sha = self.git.commit("unpromoted-today.txt", "do-not-smuggle\n", "feat: unpromoted (#701)")
        self.git.run("push", "origin", f"{self.today}:refs/heads/{self.today}")
        self.git.run("fetch", "origin", f"refs/heads/{self.today}:refs/remotes/origin/{self.today}")

        # Open PR #702 branches off today_branch and adds only its own file
        self.git.run("checkout", "-B", "pr-702", unpromoted_sha)
        pr702_sha = self.git.commit("pr702-only.txt", "safe\n", "feat: pr 702")
        self.git.run("checkout", "main")

        cand702 = PromotionCandidate(
            sha=pr702_sha, pr_number=702, head_sha=pr702_sha, comments=("APPROVE",), subject="PR #702", is_open_pr=True,
        )
        res = _promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[cand702],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({pr702_sha}),
            verify_candidate_ci=lambda _sha, _sub: (True, []),
            now=self.now,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (702,))
        promoted_files = self.git.run("ls-tree", "-r", "--name-only", res.promoted_main).splitlines()
        self.assertIn("pr702-only.txt", promoted_files)
        self.assertNotIn("unpromoted-today.txt", promoted_files)

    def test_p1_1b_open_pr_with_merge_commit_fails_closed_while_clean_pr_promotes(self) -> None:
        # Build a merge commit inside open PR #703
        self.git.run("checkout", "-B", "pr-703-side", self.base)
        side_sha = self.git.commit("side-703.txt", "side\n", "feat: side")
        self.git.run("checkout", "-B", "pr-703", self.base)
        self.git.commit("mainline-703.txt", "mainline\n", "feat: mainline")
        self.git.run("merge", "--no-ff", "-m", "merge side into pr-703", side_sha)
        merge_head = self.git.run("rev-parse", "HEAD")
        self.git.run("checkout", "main")

        bad_merge = PromotionCandidate(
            sha=merge_head, pr_number=703, head_sha=merge_head, comments=("APPROVE",), subject="PR #703", is_open_pr=True,
        )
        good_clean = self._make_candidate_commit(704, "clean-704.txt", "clean\n")

        res = _promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[bad_merge, good_clean],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({merge_head, good_clean.head_sha}),
            verify_candidate_ci=lambda _sha, _sub: (True, []),
            now=self.now,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (704,))
        self.assertEqual(len(res.ejected), 1)
        self.assertEqual(res.ejected[0].pr_number, 703)
        self.assertIn("merge_commit_requires_linear_history", res.ejected[0].reason)

    def test_p1_1c_open_pr_with_empty_and_already_promoted_commit_replays_cleanly(self) -> None:
        # Advance main with a commit whose patch-id will also exist inside open PR #705
        self.git.run("checkout", "main")
        self.git.commit("already-on-main.txt", "shared-patch\n", "feat: already on main")
        self.git.run("push", "origin", "main:refs/heads/main")
        new_main = self.git.run("rev-parse", "HEAD")

        # Open PR #705 branches from old base, has: (1) same patch as main, (2) empty commit, (3) new commit
        self.git.run("checkout", "-B", "pr-705", self.base)
        self.git.commit("already-on-main.txt", "shared-patch\n", "feat: dup patch")
        subprocess.run(
            ["git", "commit", "--allow-empty", "-m", "chore: empty trigger commit"],
            cwd=self.work, check=True, capture_output=True, text=True,
        )
        pr705_head = self.git.commit("new-705.txt", "fresh\n", "feat: new 705 change")
        self.git.run("checkout", "-B", "main", new_main)

        cand705 = PromotionCandidate(
            sha=pr705_head, pr_number=705, head_sha=pr705_head, comments=("APPROVE",), subject="PR #705", is_open_pr=True,
        )
        res = _promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[cand705],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({pr705_head}),
            verify_candidate_ci=lambda _sha, _sub: (True, []),
            expected_main_sha=new_main,
            now=self.now,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (705,))
        self.assertEqual(res.ejected, ())
        promoted_files = self.git.run("ls-tree", "-r", "--name-only", res.promoted_main).splitlines()
        self.assertIn("new-705.txt", promoted_files)
        self.assertIn("already-on-main.txt", promoted_files)

    def test_p1_2_bisect_cache_hit_and_last_chunk_fail_sync_remote_staging_before_owner_gate(self) -> None:
        # Case A: single chunk [711, 712] -> combined fails, left (711) passes & cached, right (712) fails & overwrites remote staging
        c1 = self._make_candidate_commit(711, "ok-711.txt", "ok\n")
        c2 = self._make_candidate_commit(712, "bad-712.txt", "bad\n")
        pr1 = _make_candidate_pr(711, c1.head_sha)
        pr2 = _make_candidate_pr(712, c2.head_sha)

        observed_a: dict[str, str] = {}

        def wait_ci_a(_get_checks: Any, sha: str, **_kw: Any) -> Tuple[bool, List[str]]:
            files = self.git.run("ls-tree", "-r", "--name-only", sha).splitlines()
            return ("bad-712.txt" not in files), ([] if "bad-712.txt" not in files else ["ci-fail-712"])

        def owner_cb_a(target_sha: str, prs: Sequence[int], split_branch: str) -> Tuple[str, Any, Sequence[int]]:
            observed_a["target_sha"] = target_sha
            observed_a["remote_sha"] = self._remote_ref(f"refs/heads/{split_branch}")
            return target_sha, SimpleNamespace(approved=True), list(prs)

        res_a = promote_approved_candidates(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            lock_path=self.lock_path,
            today_branch=self.today,
            tag_base="v2026.12.09",
            expected_main_sha=self.base,
            accepted_prs=[711, 712],
            candidate_prs=[pr1, pr2],
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({c1.head_sha, c2.head_sha}),
            session_verifier=None,
            batch_size=4,
            timeout_per_pr=30,
            now=self.now,
            wait_for_checks=wait_ci_a,
            on_promotion_started=lambda: None,
            write_tx_checkpoint=release_train._write_tx_checkpoint,
            clear_tx_checkpoint=release_train._clear_tx_checkpoint,
            run_phase2_promotion=release_train.run_phase2_promotion,
            owner_approval_callback=owner_cb_a,
        )
        self.assertTrue(res_a.promoted)
        self.assertEqual(res_a.accepted_prs, (711,))
        self.assertEqual(observed_a["remote_sha"], observed_a["target_sha"])

        # Case B: batch_size=1 so chunk 1 ([713]) passes and last chunk ([714]) fails completely
        self.git.run("fetch", "origin", "main")
        base_b = self.git.run("rev-parse", "FETCH_HEAD")
        self.git.run("checkout", "-B", "main", base_b)
        self.base = base_b
        c3 = self._make_candidate_commit(713, "ok-713.txt", "ok\n")
        c4 = self._make_candidate_commit(714, "bad-714.txt", "bad\n")
        pr3 = _make_candidate_pr(713, c3.head_sha)
        pr4 = _make_candidate_pr(714, c4.head_sha)
        observed_b: dict[str, str] = {}

        def wait_ci_b(_get_checks: Any, sha: str, **_kw: Any) -> Tuple[bool, List[str]]:
            files = self.git.run("ls-tree", "-r", "--name-only", sha).splitlines()
            return ("bad-714.txt" not in files), ([] if "bad-714.txt" not in files else ["ci-fail-714"])

        def owner_cb_b(target_sha: str, prs: Sequence[int], split_branch: str) -> Tuple[str, Any, Sequence[int]]:
            observed_b["target_sha"] = target_sha
            observed_b["remote_sha"] = self._remote_ref(f"refs/heads/{split_branch}")
            return target_sha, SimpleNamespace(approved=True), list(prs)

        res_b = promote_approved_candidates(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            lock_path=self.lock_path,
            today_branch=self.today,
            tag_base="v2026.12.09",
            expected_main_sha=base_b,
            accepted_prs=[713, 714],
            candidate_prs=[pr3, pr4],
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({c3.head_sha, c4.head_sha}),
            session_verifier=None,
            batch_size=1,
            timeout_per_pr=30,
            now=self.now,
            wait_for_checks=wait_ci_b,
            on_promotion_started=lambda: None,
            write_tx_checkpoint=release_train._write_tx_checkpoint,
            clear_tx_checkpoint=release_train._clear_tx_checkpoint,
            run_phase2_promotion=release_train.run_phase2_promotion,
            owner_approval_callback=owner_cb_b,
        )
        self.assertTrue(res_b.promoted)
        self.assertEqual(res_b.accepted_prs, (713,))
        self.assertEqual(observed_b["remote_sha"], observed_b["target_sha"])

    def test_p2_1_isolated_integrated_pr_forces_partial_batch_to_preserve_today_branch(self) -> None:
        # today_branch has two integrated commits: 721 (good) -> 722 (bad evidence)
        self.git.run("checkout", "-B", self.today, self.base)
        sha1 = self.git.commit("int-721.txt", "one\n", "feat: int 721 (#721)")
        sha2 = self.git.commit("int-722.txt", "two\n", "feat: int 722 (#722)")
        self.git.run("push", "origin", f"{self.today}:refs/heads/{self.today}")
        self.git.run("checkout", "main")

        c1 = PromotionCandidate(sha=sha1, pr_number=721, head_sha=sha1, comments=("APPROVE",), is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=722, head_sha=sha2, comments=(), is_open_pr=False)

        captured_tx: dict[str, Any] = {}
        real_phase2 = release_train.run_phase2_promotion

        def spy_phase2(gh: Any, cwd: str, tx: dict[str, Any], *args: Any, **kwargs: Any) -> str:
            captured_tx.update(tx)
            return real_phase2(gh, cwd, tx, *args, **kwargs)

        res = _promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({sha1}),
            verify_candidate_ci=lambda _sha, _sub: (True, []),
            run_phase2_promotion_fn=spy_phase2,
            partial_batch=False,
            now=self.now,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (721,))
        self.assertTrue(captured_tx.get("partial_batch"))
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), sha2)
        self.assertFalse(any(branch == self.today and force for branch, force in self.gh.unlocks))

    def test_p2_2_orphan_remote_staging_cleaned_when_first_push_times_out_after_server_update(self) -> None:
        c1 = self._make_candidate_commit(731, "timeout-731.txt", "t\n")
        pr1 = _make_candidate_pr(731, c1.head_sha)
        real_git_remote = self.gh._git_remote
        simulated_timeout_done = False

        def flaky_git_remote(args: Sequence[str], *, cwd: str, timeout: int = 120) -> str:
            nonlocal simulated_timeout_done
            out = real_git_remote(args, cwd=cwd, timeout=timeout)
            if not simulated_timeout_done and args and args[0] == "push" and "release-staging/split-" in " ".join(args):
                simulated_timeout_done = True
                raise TimeoutError("simulated client timeout after remote push succeeded")
            return out

        self.gh._git_remote = flaky_git_remote  # type: ignore[method-assign]
        with self.assertRaisesRegex(TimeoutError, "simulated client timeout"):
            promote_approved_candidates(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                lock_path=self.lock_path,
                today_branch=self.today,
                tag_base="v2026.12.09",
                expected_main_sha=self.base,
                accepted_prs=[731],
                candidate_prs=[pr1],
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({c1.head_sha}),
                session_verifier=None,
                batch_size=4,
                timeout_per_pr=30,
                now=self.now,
                wait_for_checks=lambda *_a, **_kw: (True, []),
                on_promotion_started=lambda: None,
                write_tx_checkpoint=release_train._write_tx_checkpoint,
                clear_tx_checkpoint=release_train._clear_tx_checkpoint,
                run_phase2_promotion=release_train.run_phase2_promotion,
                owner_approval_callback=lambda sha, prs, *_r: (sha, SimpleNamespace(approved=True), list(prs)),
            )
        remote_heads = subprocess.run(
            ["git", "--git-dir", str(self.bare), "for-each-ref", "--format=%(refname)", "refs/heads/release-staging/"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        self.assertEqual(remote_heads, "")

    def test_p2_3_eject_pr_api_failure_after_phase2_does_not_abort_or_drop_skipped(self) -> None:
        # Advance main with a commit so PR #743 will be skipped as idempotent
        self.git.run("checkout", "main")
        self.git.commit("pre-743.txt", "already\n", "feat: pre 743")
        self.git.run("push", "origin", "main:refs/heads/main")
        new_main = self.git.run("rev-parse", "HEAD")

        c_dup = self._make_candidate_commit(743, "pre-743.txt", "already\n")
        self.base = new_main
        c_good = self._make_candidate_commit(741, "good-741.txt", "good\n")
        c_bad = self._make_candidate_commit(742, "bad-742.txt", "bad\n")
        pr_good = _make_candidate_pr(741, c_good.head_sha)
        pr_bad = _make_candidate_pr(742, c_bad.head_sha, comments=())
        pr_dup = _make_candidate_pr(743, c_dup.head_sha)

        def failing_eject(pr_num: int, reason: str) -> None:
            raise RuntimeError(f"transient 502 while ejecting #{pr_num}: {reason}")

        self.gh.eject_pr = failing_eject  # type: ignore[method-assign]
        ejected_list: List[dict[str, Any]] = []
        skipped_list: List[Tuple[int, str]] = []

        _sha, accepted, _dec, _diag, _owners, _chief, tag, promoted = run_decoupled_promotion_with_owner_gate(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            lock_path=self.lock_path,
            today_branch=self.today,
            staging_branch=self.today.replace("release/", "release-staging/", 1),
            tag_base="v2026.12.09",
            main_sha=new_main,
            last_good_sha=new_main,
            integrated_prs=[],
            surviving_prs=[pr_good, pr_bad, pr_dup],
            active_required=("rust-workspace-test",),
            timeout_per_pr=30,
            batch_size=4,
            target_now=self.now,
            chatgpt_eval_cmd=None,
            approval_issue=None,
            session_db=None,
            ejected=ejected_list,
            skipped=skipped_list,
            push_staging_fn=lambda: None,
            wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            verify_review_evidence_fn=_make_review_verifier({c_good.head_sha}),
            session_verifier=None,
            verify_owner_session_fn=lambda *_a, **_kw: (True, "ok"),
            run_owner_approval_gate_fn=lambda _g, _r, _d, _m, _i, tsha, _tb, _sb, gi, gs, *_a, **_k: (
                tsha, [p.number for p in [*gi, *gs]], SimpleNamespace(approved=True), [], [], "A"
            ),
            on_promotion_started=lambda: None,
            write_tx_checkpoint_fn=release_train._write_tx_checkpoint,
            clear_tx_checkpoint_fn=release_train._clear_tx_checkpoint,
            run_phase2_promotion_fn=release_train.run_phase2_promotion,
        )
        self.assertTrue(promoted)
        self.assertIsNotNone(tag)
        self.assertEqual(accepted, [741])
        self.assertTrue(any(item["number"] == 742 for item in ejected_list))
        self.assertEqual(skipped_list, [(743, "already_promoted_patch_id")])



    def test_p0_linear_prefix_fast_forwards_preserving_original_shas_no_divergence(self) -> None:
        self.git.run("checkout", "-B", self.today, self.base)
        shas = [
            self.git.commit(f"lin-{i}.txt", f"payload-{i}\n", f"feat: linear {i} (#{800 + i})")
            for i in range(1, 7)
        ]
        self.git.run("push", "origin", f"{self.today}:refs/heads/{self.today}")
        self.git.run("checkout", "main")

        cands = [
            PromotionCandidate(
                sha=sha, pr_number=800 + i, head_sha=sha, comments=("APPROVE",),
                subject=f"feat: linear {i} (#{800 + i})", is_open_pr=False,
            )
            for i, sha in enumerate(shas, start=1)
        ]
        # Batch 1: promote first 4 commits (partial_batch=True) -> true FF, exact SHA preserved
        res1 = _promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=cands[:4],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(set(shas[:4])),
            verify_candidate_ci=lambda _sha, _sub: (True, []),
            partial_batch=True,
            now=self.now,
        )
        self.assertTrue(res1.promoted)
        self.assertEqual(res1.accepted_prs, (801, 802, 803, 804))
        self.assertEqual(res1.promoted_main, shas[3])
        self.assertEqual(self._remote_ref("refs/heads/main"), shas[3])
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), shas[5])
        anc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", shas[3], shas[5]],
            cwd=self.work, capture_output=True, text=True,
        )
        self.assertEqual(anc.returncode, 0)
        log_msg = self.git.run("log", "--format=%B", f"{self.base}..{shas[3]}")
        self.assertNotIn("cherry picked from commit", log_msg)

        # Batch 2: promote remaining 2 commits -> converges cleanly with zero divergence
        res2 = _promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=cands[4:],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(set(shas[4:])),
            verify_candidate_ci=lambda _sha, _sub: (True, []),
            expected_main_sha=shas[3],
            partial_batch=False,
            now=self.now,
        )
        self.assertTrue(res2.promoted)
        self.assertEqual(res2.accepted_prs, (805, 806))
        self.assertEqual(res2.promoted_main, shas[5])
        self.assertEqual(self._remote_ref("refs/heads/main"), self._remote_ref(f"refs/heads/{self.today}"))

    def test_p0_skipped_middle_commit_falls_back_to_controlled_replay(self) -> None:
        self.git.run("checkout", "-B", self.today, self.base)
        s1 = self.git.commit("keep1.txt", "1\n", "feat: keep1 (#811)")
        s2 = self.git.commit("bad2.txt", "2\n", "feat: bad2 (#812)")
        s3 = self.git.commit("keep3.txt", "3\n", "feat: keep3 (#813)")
        self.git.run("push", "origin", f"{self.today}:refs/heads/{self.today}")
        self.git.run("checkout", "main")

        cands = [
            PromotionCandidate(sha=s1, pr_number=811, head_sha=s1, comments=("APPROVE",), is_open_pr=False),
            PromotionCandidate(sha=s2, pr_number=812, head_sha=s2, comments=("APPROVE",), is_open_pr=False),
            PromotionCandidate(sha=s3, pr_number=813, head_sha=s3, comments=("APPROVE",), is_open_pr=False),
        ]

        def ci_reject_s2(sha: str, _sub: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
            files = self.git.run("ls-tree", "-r", "--name-only", sha).splitlines()
            return ("bad2.txt" not in files), ([] if "bad2.txt" not in files else ["ci-fail-812"])

        res = _promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=cands,
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({s1, s2, s3}),
            verify_candidate_ci=ci_reject_s2,
            now=self.now,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (811, 813))
        self.assertNotEqual(res.promoted_main, s3)
        files = set(self.git.run("ls-tree", "-r", "--name-only", res.promoted_main).splitlines())
        self.assertTrue({"keep1.txt", "keep3.txt"}.issubset(files))
        self.assertNotIn("bad2.txt", files)

    def test_p0_filter_retains_empty_patch_id_results_and_skips_only_known_ids(self) -> None:
        from unittest import mock
        import scripts.ci.release_train_promotion_split as ps

        self.git.run("checkout", "-B", "pr-821", self.base)
        c1 = self.git.commit("p821-a.txt", "a\n", "feat: p821 a")
        c2 = self.git.commit("p821-b.txt", "b\n", "feat: p821 b")
        self.git.run("checkout", "main")
        cand = PromotionCandidate(sha=c2, pr_number=821, head_sha=c2, is_open_pr=True)

        def run_filter(raw_pids: Sequence[Any], promoted: Sequence[str] = (), count: int = 1) -> Any:
            candidates = [cand] * count
            with mock.patch.object(ps, "_resolve_candidate_commit_shas", return_value=([c1] * len(raw_pids), None)):
                with mock.patch.object(ps, "_patch_id", side_effect=list(raw_pids) * count):
                    return ps.filter_idempotent_candidates(candidates, str(self.work), promoted, base_sha=self.base)

        for raw_pids in ([None], ["1" * 40, None], []):
            remaining, skipped, invalid = run_filter(raw_pids, {"1" * 40})
            self.assertEqual(remaining, [cand])
            self.assertEqual(skipped, [])
            self.assertEqual(invalid, [])

        remaining, skipped, _ = run_filter(["1" * 40, "4" * 40], {"1" * 40, "4" * 40})
        self.assertEqual((remaining, skipped), ([], [cand]))
        remaining, skipped, _ = run_filter(["2" * 40], {"1" * 40})
        self.assertEqual((remaining, skipped), ([cand], []))
        remaining, skipped, _ = run_filter(["3" * 40, "5" * 40], count=2)
        self.assertEqual((remaining, skipped), ([cand], [cand]))

    def test_p0_filter_idempotent_candidates_fail_closed_when_patch_id_is_none(self) -> None:
        from unittest import mock
        import scripts.ci.release_train_promotion_split as ps

        self.git.run("checkout", "-B", "pr-820", self.base)
        c1 = self.git.commit("p820-a.txt", "a\n", "feat: p820 a")
        c2 = self.git.commit("p820-b.txt", "b\n", "feat: p820 b")
        self.git.run("checkout", "main")
        cand = PromotionCandidate(sha=c2, pr_number=820, head_sha=c2, comments=("APPROVE",), is_open_pr=True)

        # Case A: every commit returns _patch_id=None -> MUST retain (never silently skip)
        with mock.patch.object(ps, "_patch_id", return_value=None):
            rem, skipped, invalid = ps.filter_idempotent_candidates(
                [cand], str(self.work), {"1" * 40}, base_sha=self.base,
            )
        self.assertEqual([c.pr_number for c in rem], [820])
        self.assertEqual(skipped, [])
        self.assertEqual(invalid, [])

        # Case B: first commit already promoted, second returns _patch_id=None -> MUST retain
        with mock.patch.object(ps, "_patch_id", side_effect=lambda sha, _d: "1" * 40 if sha == c1 else None):
            rem2, skipped2, invalid2 = ps.filter_idempotent_candidates(
                [cand], str(self.work), {"1" * 40}, base_sha=self.base,
            )
        self.assertEqual([c.pr_number for c in rem2], [820])
        self.assertEqual(skipped2, [])
        self.assertEqual(invalid2, [])

        # Case C: isolate_and_build_promotion_head must retain non-empty commit when _patch_id is None
        with mock.patch.object(ps, "_patch_id", return_value=None):
            head_sha, accepted, ejected = ps.isolate_and_build_promotion_head(
                [cand],
                base_sha=self.base,
                staging_branch="release-staging/p0-none-pid",
                repo_dir=str(self.work),
                verify_candidate_ci=lambda _sha, _sub: (True, []),
                promoted_patch_ids={"1" * 40},
            )
        self.assertEqual([c.pr_number for c in accepted], [820])
        self.assertEqual(ejected, [])
        # Tier-2 PR Squash flattens the 2-commit open PR into 1 atomic linear commit with identical tree.
        self.assertNotEqual(head_sha, self.base)
        self.assertEqual(
            self.git.run("rev-parse", f"{head_sha}^{{tree}}"),
            self.git.run("rev-parse", f"{c2}^{{tree}}"),
        )
        self.assertEqual(self.git.run("rev-list", "--count", f"{self.base}..{head_sha}"), "1")



    def test_issue_203_fresh_staging_branch_allocated_per_split_push_and_old_branch_cleaned(self) -> None:
        c1 = self._make_candidate_commit(761, "good-761.txt", "good1\n")
        c2 = self._make_candidate_commit(762, "bad-762.txt", "bad2\n")
        pr1 = _make_candidate_pr(761, c1.head_sha)
        pr2 = _make_candidate_pr(762, c2.head_sha)

        real_git_remote = self.gh._git_remote
        created_branches: List[str] = []
        deleted_branches: List[str] = []
        approval_branches: List[str] = []

        def tracking_git_remote(args: Sequence[str], *, cwd: str, timeout: int = 120) -> str:
            if args and args[0] == "push":
                refspec = args[-1]
                lease = args[1] if len(args) > 1 else ""
                if refspec.startswith(":refs/heads/release-staging/split-"):
                    deleted_branches.append(refspec.split(":refs/heads/", 1)[1])
                elif ":refs/heads/release-staging/split-" in refspec:
                    branch_name = refspec.split(":refs/heads/", 1)[1]
                    self.assertEqual(lease, f"--force-with-lease=refs/heads/{branch_name}:")
                    created_branches.append(branch_name)
            return real_git_remote(args, cwd=cwd, timeout=timeout)

        self.gh._git_remote = tracking_git_remote  # type: ignore[method-assign]

        def selective_wait(_get_runs, sha: str, **_kw):
            # Reject combined commit (contains bad-762.txt) and bad-only commit; pass good-only commit
            files = subprocess.run(
                ["git", "-C", str(self.work), "ls-tree", "-r", "--name-only", sha],
                check=True, capture_output=True, text=True,
            ).stdout.splitlines()
            if "bad-762.txt" in files:
                return False, ["rust-workspace-test"]
            return True, []

        def approve_cb(sha: str, prs: Sequence[int], branch: str = "", **_kw):
            approval_branches.append(branch)
            return sha, SimpleNamespace(approved=True), list(prs)

        res = promote_approved_candidates(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            lock_path=self.lock_path,
            today_branch=self.today,
            tag_base="v2026.12.09",
            expected_main_sha=self.base,
            accepted_prs=[761, 762],
            candidate_prs=[pr1, pr2],
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({c1.head_sha, c2.head_sha}),
            session_verifier=None,
            batch_size=4,
            timeout_per_pr=30,
            now=self.now,
            wait_for_checks=selective_wait,
            on_promotion_started=lambda: None,
            write_tx_checkpoint=release_train._write_tx_checkpoint,
            clear_tx_checkpoint=release_train._clear_tx_checkpoint,
            run_phase2_promotion=release_train.run_phase2_promotion,
            owner_approval_callback=approve_cb,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (761,))
        self.assertGreaterEqual(len(created_branches), 2)
        self.assertEqual(len(created_branches), len(set(created_branches)))
        # Every superseded branch and the final active branch must have been deleted
        self.assertEqual(set(deleted_branches), set(created_branches))
        self.assertEqual(approval_branches, [created_branches[-1]])
        remote_heads = subprocess.run(
            ["git", "--git-dir", str(self.bare), "for-each-ref", "--format=%(refname)", "refs/heads/release-staging/"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        self.assertEqual(remote_heads, "")

    def test_issue_203_superseded_staging_delete_failure_warns_and_does_not_block(self) -> None:
        import io
        from contextlib import redirect_stderr

        c1 = self._make_candidate_commit(771, "good-771.txt", "good1\n")
        c2 = self._make_candidate_commit(772, "bad-772.txt", "bad2\n")
        pr1 = _make_candidate_pr(771, c1.head_sha)
        pr2 = _make_candidate_pr(772, c2.head_sha)

        real_git_remote = self.gh._git_remote
        failed_once = False

        def flaky_delete_git_remote(args: Sequence[str], *, cwd: str, timeout: int = 120) -> str:
            nonlocal failed_once
            if not failed_once and args and args[0] == "push" and args[-1].startswith(":refs/heads/release-staging/split-"):
                failed_once = True
                raise RuntimeError("simulated transient delete failure")
            return real_git_remote(args, cwd=cwd, timeout=timeout)

        self.gh._git_remote = flaky_delete_git_remote  # type: ignore[method-assign]

        def selective_wait(_get_runs, sha: str, **_kw):
            files = subprocess.run(
                ["git", "-C", str(self.work), "ls-tree", "-r", "--name-only", sha],
                check=True, capture_output=True, text=True,
            ).stdout.splitlines()
            return ("bad-772.txt" not in files), ([] if "bad-772.txt" not in files else ["rust-workspace-test"])

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            res = promote_approved_candidates(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                lock_path=self.lock_path,
                today_branch=self.today,
                tag_base="v2026.12.09",
                expected_main_sha=self.base,
                accepted_prs=[771, 772],
                candidate_prs=[pr1, pr2],
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({c1.head_sha, c2.head_sha}),
                session_verifier=None,
                batch_size=4,
                timeout_per_pr=30,
                now=self.now,
                wait_for_checks=selective_wait,
                on_promotion_started=lambda: None,
                write_tx_checkpoint=release_train._write_tx_checkpoint,
                clear_tx_checkpoint=release_train._clear_tx_checkpoint,
                run_phase2_promotion=release_train.run_phase2_promotion,
                owner_approval_callback=lambda sha, prs, *_r: (sha, SimpleNamespace(approved=True), list(prs)),
            )

        self.assertTrue(res.promoted)
        self.assertTrue(failed_once)
        self.assertIn("WARNING: failed to delete split CI staging branch", err_buf.getvalue())
        self.assertIn("simulated transient delete failure", err_buf.getvalue())
        # Finally block retries cleanup so zero staging refs remain
        remote_heads = subprocess.run(
            ["git", "--git-dir", str(self.bare), "for-each-ref", "--format=%(refname)", "refs/heads/release-staging/"],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        self.assertEqual(remote_heads, "")

    def test_partial_batch_convergence_ref_override_and_fail_closed(self) -> None:
        self.git.run("checkout", "-B", self.today, self.base)
        c0 = self.git.commit("bad.txt", "bad\n", "feat: bad (#750)")
        c1 = self.git.commit("shared.txt", "v1\n", "feat: shared v1 (#751)")
        self.git.commit("shared.txt", "v2\n", "feat: shared v2 (#752)")
        self.git.run("push", "origin", f"{self.today}:refs/heads/{self.today}")
        self.git.run("checkout", "main")
        hf = self.git.commit("hotfix_386.txt", "hf\n", "fix: hotfix")
        self.git.run("push", "origin", "main:refs/heads/main")
        c_bad = PromotionCandidate(sha=c0, pr_number=750, head_sha=c0, comments=(), is_open_pr=False)
        cand = PromotionCandidate(sha=c1, pr_number=751, head_sha=c1, comments=("APPROVE",), is_open_pr=False)
        kw = dict(
            repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(self.work), today_branch=self.today,
            tag_base="v2026.12.09", candidates=[c_bad, cand], lock_path=self.lock_path,
            required_checks=("rust-workspace-test",), review_verifier=_make_review_verifier({c1}),
            verify_candidate_ci=lambda _s, _sub: (True, []), expected_main_sha=hf, now=self.now,
        )
        for pb, ov in ((False, c1), (True, hf)):
            res = _promote_decoupled_batch(self.gh, partial_batch=pb, convergence_ref_override=ov, **kw)
            self.assertFalse(res.promoted)
            self.assertTrue(any(e.pr_number == 751 and "merge_back_conflict_with_release_branch" in e.reason for e in res.ejected))
        # HOL isolation (750 rejected for evidence) with partial_batch=True still honors cut_sha override.
        ok = _promote_decoupled_batch(self.gh, partial_batch=True, convergence_ref_override=c1, **kw)
        self.assertTrue(ok.promoted)
        self.assertEqual((ok.accepted_prs, [e.pr_number for e in ok.ejected]), ((751,), [750]))




class TestLocalReplayPrescreen(unittest.TestCase):
    def test_local_replay_conflict_prescreened_with_single_ci_call(self) -> None:
        """A conflicting PR in a chunk must be isolated locally so remote CI runs only once."""
        import subprocess, tempfile
        from release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head

        with tempfile.TemporaryDirectory() as tmp:
            def git(*args: str) -> str:
                r = subprocess.run(["git", *args], cwd=tmp, check=True, capture_output=True, text=True)
                return r.stdout.strip()

            git("init", "-b", "main")
            git("config", "user.email", "ci@test.local")
            git("config", "user.name", "CI")
            (Path(tmp) / "shared.txt").write_text("base\n", encoding="utf-8")
            git("add", "shared.txt")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            git("checkout", "-b", "pr1", base_sha)
            (Path(tmp) / "shared.txt").write_text("pr1\n", encoding="utf-8")
            git("add", "shared.txt")
            git("commit", "-m", "pr1")
            sha1 = git("rev-parse", "HEAD")

            git("checkout", "-b", "pr2", base_sha)
            (Path(tmp) / "shared.txt").write_text("pr2-conflict\n", encoding="utf-8")
            git("add", "shared.txt")
            git("commit", "-m", "pr2")
            sha2 = git("rev-parse", "HEAD")

            git("checkout", "-b", "pr3", base_sha)
            (Path(tmp) / "other.txt").write_text("pr3\n", encoding="utf-8")
            git("add", "other.txt")
            git("commit", "-m", "pr3")
            sha3 = git("rev-parse", "HEAD")

            git("checkout", "main")

            ci_calls = []
            def verify_ci(head_sha: str, subset):
                ci_calls.append([c.pr_number for c in subset])
                return True, []

            cands = [
                PromotionCandidate(pr_number=1, sha=sha1, head_sha=sha1),
                PromotionCandidate(pr_number=2, sha=sha2, head_sha=sha2),
                PromotionCandidate(pr_number=3, sha=sha3, head_sha=sha3),
            ]
            _head, accepted, ejected = isolate_and_build_promotion_head(
                cands,
                base_sha=base_sha,
                staging_branch="release-staging/split-test-prescreen",
                repo_dir=tmp,
                verify_candidate_ci=verify_ci,
                batch_size=10,
            )
            self.assertEqual([c.pr_number for c in accepted], [1, 3])
            self.assertEqual([(f.pr_number, f.stage) for f in ejected], [(2, "replay")])
            self.assertEqual(ci_calls, [[1, 3]])

    def test_prescreen_does_not_taint_surviving_pr_ci_stage_on_convergence_conflict(self) -> None:
        """Full-chunk convergence conflict must not taint surviving PRs as stage='replay' when CI fails."""
        import subprocess, tempfile
        from release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head

        with tempfile.TemporaryDirectory() as tmp:
            def git(*args: str) -> str:
                r = subprocess.run(["git", *args], cwd=tmp, check=True, capture_output=True, text=True)
                return r.stdout.strip()

            git("init", "-b", "main")
            git("config", "user.email", "ci@test.local")
            git("config", "user.name", "CI")
            (Path(tmp) / "conv.txt").write_text("base\n", encoding="utf-8")
            git("add", "conv.txt")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            # convergence_ref modifies conv.txt
            git("checkout", "-b", "release/conv", base_sha)
            (Path(tmp) / "conv.txt").write_text("release-branch-change\n", encoding="utf-8")
            git("add", "conv.txt")
            git("commit", "-m", "conv change")
            conv_sha = git("rev-parse", "HEAD")

            # PR 1: conflicts with convergence_ref on conv.txt
            git("checkout", "-b", "pr1", base_sha)
            (Path(tmp) / "conv.txt").write_text("pr1-conflict\n", encoding="utf-8")
            git("add", "conv.txt")
            git("commit", "-m", "pr1")
            sha1 = git("rev-parse", "HEAD")

            # PR 2: clean against convergence_ref, but fails remote CI
            git("checkout", "-b", "pr2", base_sha)
            (Path(tmp) / "clean.txt").write_text("pr2\n", encoding="utf-8")
            git("add", "clean.txt")
            git("commit", "-m", "pr2")
            sha2 = git("rev-parse", "HEAD")

            git("checkout", "main")

            def verify_ci(head_sha: str, subset):
                if any(c.pr_number == 2 for c in subset):
                    return False, ["PR Gate failed"]
                return True, []

            cands = [
                PromotionCandidate(pr_number=1, sha=sha1, head_sha=sha1),
                PromotionCandidate(pr_number=2, sha=sha2, head_sha=sha2),
            ]
            _head, accepted, ejected = isolate_and_build_promotion_head(
                cands,
                base_sha=base_sha,
                staging_branch="release-staging/split-test-conv-taint",
                repo_dir=tmp,
                verify_candidate_ci=verify_ci,
                batch_size=10,
                convergence_ref=conv_sha,
            )
            self.assertEqual(accepted, [])
            by_pr = {f.pr_number: f.stage for f in ejected}
            self.assertEqual(by_pr, {1: "replay", 2: "ci"})

    def test_prescreen_all_conflicting_skips_remote_ci_completely(self) -> None:
        """When every unit in a chunk conflicts with convergence_ref, remote CI is called 0 times."""
        import subprocess, tempfile
        from release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head

        with tempfile.TemporaryDirectory() as tmp:
            def git(*args: str) -> str:
                r = subprocess.run(["git", *args], cwd=tmp, check=True, capture_output=True, text=True)
                return r.stdout.strip()

            git("init", "-b", "main")
            git("config", "user.email", "ci@test.local")
            git("config", "user.name", "CI")
            (Path(tmp) / "conv.txt").write_text("base\n", encoding="utf-8")
            git("add", "conv.txt")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            git("checkout", "-b", "release/conv", base_sha)
            (Path(tmp) / "conv.txt").write_text("conv\n", encoding="utf-8")
            git("add", "conv.txt")
            git("commit", "-m", "conv")
            conv_sha = git("rev-parse", "HEAD")

            git("checkout", "-b", "pr1", base_sha)
            (Path(tmp) / "conv.txt").write_text("pr1\n", encoding="utf-8")
            git("add", "conv.txt")
            git("commit", "-m", "pr1")
            sha1 = git("rev-parse", "HEAD")

            git("checkout", "-b", "pr2", base_sha)
            (Path(tmp) / "conv.txt").write_text("pr2\n", encoding="utf-8")
            git("add", "conv.txt")
            git("commit", "-m", "pr2")
            sha2 = git("rev-parse", "HEAD")

            git("checkout", "main")
            ci_calls = []
            cands = [
                PromotionCandidate(pr_number=1, sha=sha1, head_sha=sha1),
                PromotionCandidate(pr_number=2, sha=sha2, head_sha=sha2),
            ]
            head, accepted, ejected = isolate_and_build_promotion_head(
                cands,
                base_sha=base_sha,
                staging_branch="release-staging/split-test-all-conflict",
                repo_dir=tmp,
                verify_candidate_ci=lambda h, s: (ci_calls.append(h) or True, []),
                batch_size=10,
                convergence_ref=conv_sha,
            )
            self.assertEqual(head, base_sha)
            self.assertEqual(accepted, [])
            self.assertEqual(len(ejected), 2)
            self.assertEqual(ci_calls, [])

    def test_prescreen_rev_parse_head_failure_is_fail_closed(self) -> None:
        """Infrastructure rev-parse HEAD failure during local replay must raise RuntimeError, not eject PRs."""
        import subprocess, tempfile
        from unittest import mock
        import release_train_promotion_isolation as iso
        from release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head

        with tempfile.TemporaryDirectory() as tmp:
            def git(*args: str) -> str:
                r = subprocess.run(["git", *args], cwd=tmp, check=True, capture_output=True, text=True)
                return r.stdout.strip()

            git("init", "-b", "main")
            git("config", "user.email", "ci@test.local")
            git("config", "user.name", "CI")
            (Path(tmp) / "a.txt").write_text("base\n", encoding="utf-8")
            git("add", "a.txt")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            git("checkout", "-b", "pr1", base_sha)
            (Path(tmp) / "b.txt").write_text("b\n", encoding="utf-8")
            git("add", "b.txt")
            git("commit", "-m", "pr1")
            sha1 = git("rev-parse", "HEAD")

            git("checkout", "-b", "pr2", base_sha)
            (Path(tmp) / "c.txt").write_text("c\n", encoding="utf-8")
            git("add", "c.txt")
            git("commit", "-m", "pr2")
            sha2 = git("rev-parse", "HEAD")

            git("checkout", "main")
            real_run_git = iso._run_git
            rev_parse_seen = {"n": 0}

            def flaky_run_git(repo_dir, args):
                if list(args) == ["rev-parse", "HEAD"]:
                    rev_parse_seen["n"] += 1
                    if rev_parse_seen["n"] >= 2:
                        return subprocess.CompletedProcess(args=["git", *args], returncode=128, stdout="", stderr="corrupt HEAD")
                return real_run_git(repo_dir, args)

            cands = [
                PromotionCandidate(pr_number=1, sha=sha1, head_sha=sha1),
                PromotionCandidate(pr_number=2, sha=sha2, head_sha=sha2),
            ]
            with mock.patch.object(iso, "_run_git", side_effect=flaky_run_git):
                with self.assertRaisesRegex(RuntimeError, "Fail-Closed: cannot resolve staging HEAD"):
                    isolate_and_build_promotion_head(
                        cands,
                        base_sha=base_sha,
                        staging_branch="release-staging/split-test-revparse-fail",
                        repo_dir=tmp,
                        verify_candidate_ci=lambda h, s: (True, []),
                        batch_size=10,
                    )

    def test_gemini_no_healthy_slots_classified_as_safe_failover(self) -> None:
        """Real HTTP 503 GEMINI_NO_HEALTHY_SLOTS must trigger safe failover without triggering clients-busy backoff."""
        import io
        import urllib.error
        import _release_train_http_deadline as hd

        err_no_healthy = urllib.error.HTTPError(
            "http://127.0.0.1:3394/send",
            503,
            "Service Unavailable",
            hdrs=None,
            fp=io.BytesIO(b'{"ok":false,"errorCode":"GEMINI_NO_HEALTHY_SLOTS","retryable":true,"error":"All 7 VM slot(s) are unhealthy"}'),
        )
        self.assertTrue(hd._is_safe_failover_exception(err_no_healthy))
        self.assertFalse(hd._is_gemini_clients_busy_error(err_no_healthy))

        err_busy = urllib.error.HTTPError(
            "http://127.0.0.1:3394/send",
            503,
            "Service Unavailable",
            hdrs=None,
            fp=io.BytesIO(b'{"ok":false,"errorCode":"GEMINI_CLIENTS_BUSY","retryable":true,"error":"busy"}'),
        )
        self.assertTrue(hd._is_safe_failover_exception(err_busy))
        self.assertTrue(hd._is_gemini_clients_busy_error(err_busy))

        err_ambiguous_503 = urllib.error.HTTPError(
            "http://127.0.0.1:3394/send",
            503,
            "Service Unavailable",
            hdrs=None,
            fp=io.BytesIO(b'{"ok":false,"errorCode":"UNKNOWN_503","error":"ambiguous"}'),
        )
        self.assertFalse(hd._is_safe_failover_exception(err_ambiguous_503))



if __name__ == "__main__":
    unittest.main()
