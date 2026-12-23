"""Real-git regression tests for Issue #455:
1. Main-landed supersedes prior to merge-base.
2. enforce_replayed_pair_atomicity false rollback on skipped_empty attestors.
3. Avoid premature baseline merge-tree short-circuit before supersedes lookup.
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from _release_train_attested_replay import (
    build_tail_supersedes_provider,
    rollback_unpaired_replayed_commits,
)
from _release_train_conflict_reconciliation import (
    _extract_superseded_commit_refs,
    _matches_commit_sha,
    discover_main_history_supersedes_shas,
    load_tail_supersedes_candidates,
    select_conflict_reconciliation_strategy,
)
from release_train_convergence import enforce_replayed_pair_atomicity
from release_train_git_utils import merge_tree_conflicts, replay_verified_commits


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=check,
    )


def _init_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


def _commit_files(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel_path, content in files.items():
        full = repo / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
        _git(repo, "add", rel_path)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _make_verified_item(
    sha: str,
    pr_number: int,
    *,
    supersedes_commits: Sequence[str] = (),
    body: str = "",
    include_body_digest: bool = True,
    merged_at: str = "2026-12-15T00:00:00Z",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    review_evidence: Dict[str, Any] = {
        "verified_head_sha": sha,
        "verified_via": "owner_review_evidence",
    }
    if supersedes_commits:
        review_evidence["supersedes_commits"] = list(supersedes_commits)
    if body and include_body_digest:
        review_evidence["verified_pr_body_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    item: Dict[str, Any] = {
        "pr_number": pr_number,
        "commit": {"sha": sha, "subject": f"PR #{pr_number}"},
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "mergedAt": merged_at,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "body": body,
        },
        "review_evidence": review_evidence,
    }
    if extra:
        item.update(extra)
    return item


class TestIssue455MainHistorySupersedes(unittest.TestCase):
    """Bug 1: Verified supersedes commits already landed on main prior to merge-base."""

    def test_main_landed_cherry_pick_superseder_prior_to_merge_base_reconciles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            base = _commit_files(repo, {"shared.py": "v = 0\n", "keep.py": "k = 0\n"}, "base")
            # Earlier release branch produced victim and superseder #4334.
            _git(repo, "checkout", "-b", "release/2026-12-21", base)
            victim_old = _commit_files(
                repo, {"shared.py": "v = 1\n", "keep.py": "k = 1\n"}, "PR #3945: victim"
            )
            sup_sha = _commit_files(
                repo, {"shared.py": "v = 2\n"}, f"PR #4334: supersede\n\nAimba-Supersedes-Commit: {victim_old}"
            )

            # Promote #4334 onto main via cherry-pick -x, then advance main to merge-base.
            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "v = 99\n"}, "main hotfix")
            cp = _git(repo, "cherry-pick", "-x", "-X", "theirs", sup_sha, check=False)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            merge_base = _commit_files(repo, {"main_only.py": "m = 1\n"}, "advance main to merge-base")
            main_tip = _commit_files(repo, {"main_later.py": "m = 2\n"}, "advance main past merge-base")

            # New release/2026-12-23 carries victim_old (via merge/history) while sup_sha is NOT in main..release.
            _git(repo, "checkout", "-b", "release/2026-12-23", merge_base)
            # Simulate victim commit in main..release (e.g. carried over from side branch) whose SHA matches victim_sha.
            _git(repo, "checkout", "-b", "side-victim", base)
            victim_sha = _commit_files(
                repo, {"shared.py": "v = 1\n", "keep.py": "k = 1\n"}, "PR #3945: victim on release"
            )
            _git(repo, "checkout", "release/2026-12-23")
            # Merge side-victim with ours on shared.py so release tip itself is clean against main.
            m_proc = _git(repo, "merge", "--no-commit", "--no-ff", victim_sha, check=False)
            if m_proc.returncode != 0:
                _git(repo, "checkout", "--ours", "shared.py")
                _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "merge carryover")
            release_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Verify sup_sha is NOT in main..release raw_commit_shas.
            raw_commit_shas = [victim_sha]
            self.assertNotIn(sup_sha, raw_commit_shas)

            victim_item = _make_verified_item(victim_sha, 3945)
            sup_item = _make_verified_item(sup_sha, 4334, supersedes_commits=[victim_sha])
            audited_calls: List[List[str]] = []

            def run_audit_fn(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audited_calls.append(list(shas))
                return ([sup_item] if sup_sha in shas else []), []

            provider = build_tail_supersedes_provider(
                raw_commit_shas=raw_commit_shas,
                already_replayed_shas=set(),
                in_batch_verified=[victim_item],
                run_audit_fn=run_audit_fn,
                full_convergence_ref=release_tip,
                main_sha=main_tip,
                run_git=run_git,
            )

            # Calling provider twice must reuse per-SHA audit cache (no redundant re-audit).
            first_cands = provider(victim_sha)
            second_cands = provider(victim_sha)
            self.assertEqual([c["pr_number"] for c in first_cands], [4334])
            self.assertEqual([c["pr_number"] for c in second_cands], [4334])
            self.assertTrue(first_cands[0].get("supersedes_already_landed_on_main"))
            self.assertEqual(len(audited_calls), 1)

            _git(repo, "checkout", "-b", "staging", main_tip)
            replayed, ejected = replay_verified_commits(
                [victim_item],
                run_git,
                convergence_ref=release_tip,
                external_later_items_fn=provider,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([it["pr_number"] for it in replayed], [3945])
            self.assertEqual((repo / "keep.py").read_text(encoding="utf-8"), "k = 1\n")
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "v = 2\n")

    def test_main_landed_direct_ancestor_prior_to_merge_base_without_trailer_reconciles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            base = _commit_files(repo, {"shared.py": "v = 0\n", "keep.py": "k = 0\n"}, "base")
            # Direct ancestor on main prior to merge-base, WITHOUT any Supersedes-Commit text in git log.
            sup_sha = _commit_files(repo, {"shared.py": "v = 2\n"}, "PR #4380: direct landing on main")
            main_tip = _commit_files(repo, {"unrelated.py": "u = 1\n"}, "main advance")

            _git(repo, "checkout", "-b", "side-victim", base)
            victim_sha = _commit_files(
                repo, {"shared.py": "v = 1\n", "keep.py": "k = 1\n"}, "PR #4046: victim"
            )

            discovered = discover_main_history_supersedes_shas(main_tip, victim_sha, run_git)
            self.assertIn(sup_sha, discovered)

            victim_item = _make_verified_item(victim_sha, 4046)
            sup_item = _make_verified_item(sup_sha, 4380, supersedes_commits=[victim_sha])
            provider = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha],
                already_replayed_shas=set(),
                in_batch_verified=[victim_item],
                run_audit_fn=lambda shas: ([sup_item] if sup_sha in shas else [], []),
                full_convergence_ref=main_tip,
                main_sha=main_tip,
                run_git=run_git,
            )

            _git(repo, "checkout", "-b", "staging", main_tip)
            replayed, ejected = replay_verified_commits(
                [victim_item],
                run_git,
                convergence_ref=main_tip,
                external_later_items_fn=provider,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([it["pr_number"] for it in replayed], [4046])
            self.assertEqual((repo / "keep.py").read_text(encoding="utf-8"), "k = 1\n")
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "v = 2\n")

    def test_main_history_unverified_unverified_body_and_post_cutoff_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            base = _commit_files(repo, {"a.py": "v = 0\n"}, "base")
            sup_sha = _commit_files(repo, {"a.py": "v = 2\n"}, "PR #4450: main commit")
            main_tip = _commit_files(repo, {"b.py": "b = 1\n"}, "advance main")

            _git(repo, "checkout", "-b", "side-victim", base)
            victim_sha = _commit_files(repo, {"a.py": "v = 1\n"}, "victim")

            # 1. Auditor rejects main-history commit -> provider returns [].
            victim_item = _make_verified_item(victim_sha, 3945)
            prov_unverified = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha],
                already_replayed_shas=set(),
                in_batch_verified=[victim_item],
                run_audit_fn=lambda shas: ([], [{"commit": {"sha": s}, "reason": "unverified"} for s in shas]),
                main_sha=main_tip,
                run_git=run_git,
            )
            self.assertEqual(prov_unverified(victim_sha), [])

            # 2. Missing verified_pr_body_sha256 on main-history item -> strategy returns None.
            bad_body_item = _make_verified_item(
                sup_sha, 4450, body=f"Aimba-Supersedes-Commit: {victim_sha}\n", include_body_digest=False,
            )
            prov_bad_body = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha],
                already_replayed_shas=set(),
                in_batch_verified=[victim_item],
                run_audit_fn=lambda shas: ([bad_body_item] if sup_sha in shas else [], []),
                main_sha=main_tip,
                run_git=run_git,
            )
            self.assertIsNone(
                select_conflict_reconciliation_strategy(
                    victim_sha, {"a.py"}, [], main_tip, run_git,
                    merge_tree_conflicts_fn=merge_tree_conflicts,
                    extract_superseded_refs_fn=_extract_superseded_commit_refs,
                    matches_commit_sha_fn=_matches_commit_sha,
                    external_later_items_fn=prov_bad_body,
                    head_ref=main_tip,
                )
            )

            # 3. Post-cutoff mergedAt on main-history item -> strategy returns None.
            post_cutoff_item = _make_verified_item(
                sup_sha, 4451, supersedes_commits=[victim_sha], merged_at="2026-12-22T00:00:00Z",
            )
            prov_post_cutoff = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha],
                already_replayed_shas=set(),
                in_batch_verified=[victim_item],
                run_audit_fn=lambda shas: ([post_cutoff_item] if sup_sha in shas else [], []),
                main_sha=main_tip,
                run_git=run_git,
            )
            self.assertIsNone(
                select_conflict_reconciliation_strategy(
                    victim_sha, {"a.py"}, [], main_tip, run_git,
                    merge_tree_conflicts_fn=merge_tree_conflicts,
                    extract_superseded_refs_fn=_extract_superseded_commit_refs,
                    matches_commit_sha_fn=_matches_commit_sha,
                    external_later_items_fn=prov_post_cutoff,
                    head_ref=main_tip,
                )
            )

            # 4. Direct load_tail_supersedes_candidates with explicit main_history_shas.
            valid_item = _make_verified_item(sup_sha, 4334, supersedes_commits=[victim_sha])
            cands = load_tail_supersedes_candidates(
                [victim_sha], {victim_sha: 0}, {victim_sha}, [], set(),
                lambda shas: ([valid_item] if sup_sha in shas else [], []),
                main_history_shas=[sup_sha],
            )
            self.assertEqual([c["pr_number"] for c in cands], [4334])
            self.assertTrue(cands[0].get("supersedes_already_landed_on_main"))


class TestIssue455SkippedEmptyPairAtomicity(unittest.TestCase):
    """Bug 2: enforce_replayed_pair_atomicity must not falsely roll back when attestor is skipped_empty."""

    def test_skipped_empty_attestor_in_landed_shas_keeps_attested_pr(self) -> None:
        sha_a = "a" * 40
        sha_b = "b" * 40
        item_a = _make_verified_item(sha_a, 3971, extra={"attested_by_pr": 4495})
        item_b = _make_verified_item(sha_b, 4495)

        safe, extra, needed = enforce_replayed_pair_atomicity(
            [item_a],
            [],
            landed_shas={sha_a, sha_b},
            original_verified=[item_a, item_b],
        )
        self.assertFalse(needed)
        self.assertEqual(extra, [])
        self.assertEqual([it["pr_number"] for it in safe], [3971])

    def test_skipped_empty_attestor_real_git_replay_and_rollback_no_false_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            base = _commit_files(repo, {"base.txt": "0\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-23", base)
            sha_a = _commit_files(repo, {"feat_a.txt": "a\n"}, "PR #3971: attested")
            sha_b = _commit_files(repo, {"attest_b.txt": "b\n"}, "PR #4495: attestor")

            # Main already has attest_b.txt with identical content, so replaying sha_b is skipped_empty.
            _git(repo, "checkout", "main")
            main_tip = _commit_files(repo, {"attest_b.txt": "b\n"}, "main already has #4495")

            item_a = _make_verified_item(sha_a, 3971, extra={"attested_by_pr": 4495})
            item_b = _make_verified_item(sha_b, 4495)
            verified = [item_a, item_b]

            _git(repo, "checkout", "-b", "staging", main_tip)
            landed_shas: set[str] = set()
            replayed, ejected = replay_verified_commits(
                verified, run_git, landed_shas_out=landed_shas,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([it["pr_number"] for it in replayed], [3971])
            self.assertIn(sha_b, landed_shas)
            staging_head = _git(repo, "rev-parse", "HEAD").stdout.strip()

            reinit_called: List[bool] = []

            def fail_if_reinit(*args: Any, **kwargs: Any) -> Any:
                reinit_called.append(True)
                raise AssertionError("rollback should not have triggered")

            base_out, final_replayed, final_ejected = rollback_unpaired_replayed_commits(
                "staging", main_tip, staging_head, replayed, ejected,
                fail_if_reinit, run_git, {},
                landed_shas=landed_shas,
                original_verified=verified,
            )
            self.assertEqual(reinit_called, [])
            self.assertEqual(base_out, staging_head)
            self.assertEqual([it["pr_number"] for it in final_replayed], [3971])
            self.assertEqual(final_ejected, [])

    def test_ejected_unlanded_and_broken_chain_attestors_still_fail_closed(self) -> None:
        sha_a = "1" * 40
        sha_b = "2" * 40
        sha_c = "3" * 40
        item_a = _make_verified_item(sha_a, 3971, extra={"attested_by_pr": 4495})
        item_b = _make_verified_item(sha_b, 4495)

        # 1. Ejected attestor (even if SHA present in landed_shas) -> must roll back.
        safe1, extra1, needed1 = enforce_replayed_pair_atomicity(
            [item_a],
            [{"number": 4495, "commit": sha_b, "reason": "conflict"}],
            landed_shas={sha_a, sha_b},
            original_verified=[item_a, item_b],
        )
        self.assertTrue(needed1)
        self.assertEqual(safe1, [])
        self.assertEqual(extra1[0]["number"], 3971)

        # 2. Unlanded attestor (not in replayed_prs and not in landed_shas) -> must roll back.
        safe2, extra2, needed2 = enforce_replayed_pair_atomicity(
            [item_a],
            [],
            landed_shas={sha_a},
            original_verified=[item_a, item_b],
        )
        self.assertTrue(needed2)
        self.assertEqual(safe2, [])
        self.assertEqual(extra2[0]["number"], 3971)

        # 3. Chained attestation A -> B (skipped_empty) -> C (ejected) -> must roll back A.
        item_b_chained = _make_verified_item(sha_b, 4495, extra={"attested_by_pr": 4496})
        item_c = _make_verified_item(sha_c, 4496)
        safe3, extra3, needed3 = enforce_replayed_pair_atomicity(
            [item_a],
            [{"number": 4496, "commit": sha_c, "reason": "conflict"}],
            landed_shas={sha_a, sha_b},
            original_verified=[item_a, item_b_chained, item_c],
        )
        self.assertTrue(needed3)
        self.assertEqual(safe3, [])
        self.assertEqual(extra3[0]["number"], 3971)

        # 4. Without original_verified (legacy caller), absent attestor still rolls back fail-closed.
        safe4, extra4, needed4 = enforce_replayed_pair_atomicity(
            [item_a], [], landed_shas={sha_a, sha_b},
        )
        self.assertTrue(needed4)
        self.assertEqual(safe4, [])


class TestIssue455BaselineMergeTreeShortCircuit(unittest.TestCase):
    """Bug 3: Do not abort before supersedes lookup when convergence_ref has an unrelated baseline conflict."""

    def test_baseline_conflict_on_full_convergence_ref_does_not_block_valid_superseder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            base = _commit_files(repo, {"pr-gate.yml": "v = 0\n", "keep.py": "k = 0\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-23", base)
            victim_sha = _commit_files(
                repo, {"pr-gate.yml": "v = 1\n", "keep.py": "k = 1\n"}, "PR #3900: victim"
            )
            # Tail superseder #4487 resolves pr-gate.yml to match main's content.
            sup_sha = _commit_files(
                repo, {"pr-gate.yml": "v = 99\n"}, "PR #4487: superseder"
            )
            # Later unrelated commit on release re-introduces a conflict on pr-gate.yml at full_convergence_ref.
            release_tip = _commit_files(
                repo, {"pr-gate.yml": "v = 777\n"}, "PR #4499: later conflicting release commit"
            )

            _git(repo, "checkout", "main")
            main_tip = _commit_files(repo, {"pr-gate.yml": "v = 99\n"}, "main hotfix")

            # Confirm baseline merge-tree(release_tip, main_tip) STILL conflicts on pr-gate.yml,
            # while merge-tree(sup_sha, main_tip) is clean.
            mt_rel, mt_rel_files = merge_tree_conflicts(release_tip, main_tip, run_git)
            self.assertTrue(mt_rel)
            self.assertIn("pr-gate.yml", mt_rel_files)
            mt_sup, mt_sup_files = merge_tree_conflicts(sup_sha, main_tip, run_git)
            self.assertFalse(mt_sup)
            self.assertEqual(mt_sup_files, [])

            sup_item = _make_verified_item(sup_sha, 4487, supersedes_commits=[victim_sha])
            # Case A: external tail superseder (full_convergence_ref == convergence_ref == release_tip).
            ext_fn = lambda _sha: [sup_item]
            setattr(ext_fn, "full_convergence_ref", release_tip)
            credit_ext: Dict[str, Any] = {}
            pulled_ext: List[Any] = []
            strat_ext = select_conflict_reconciliation_strategy(
                victim_sha, {"pr-gate.yml"}, [], release_tip, run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                supersedes_credit_out=credit_ext,
                external_later_items_fn=ext_fn,
                pulled_superseder_out=pulled_ext,
                head_ref=main_tip,
            )
            self.assertEqual(strat_ext, "ours")
            self.assertEqual(credit_ext[victim_sha], {sup_sha})
            self.assertEqual([it["pr_number"] for it in pulled_ext], [4487])

            # Case B: in-batch superseder in later_items.
            credit_in: Dict[str, Any] = {}
            strat_in = select_conflict_reconciliation_strategy(
                victim_sha, {"pr-gate.yml"}, [sup_item], release_tip, run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                supersedes_credit_out=credit_in,
                head_ref=main_tip,
            )
            self.assertEqual(strat_in, "ours")
            self.assertEqual(credit_in[victim_sha], {sup_sha})

    def test_conflicting_superseder_itself_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            base = _commit_files(repo, {"pr-gate.yml": "v = 0\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-23", base)
            victim_sha = _commit_files(repo, {"pr-gate.yml": "v = 1\n"}, "victim")
            # Superseder STILL conflicts with main on pr-gate.yml.
            bad_sup_sha = _commit_files(repo, {"pr-gate.yml": "v = 2\n"}, "conflicting superseder")

            _git(repo, "checkout", "main")
            main_tip = _commit_files(repo, {"pr-gate.yml": "v = 99\n"}, "main hotfix")

            bad_sup_item = _make_verified_item(bad_sup_sha, 4488, supersedes_commits=[victim_sha])
            strat = select_conflict_reconciliation_strategy(
                victim_sha, {"pr-gate.yml"}, [bad_sup_item], bad_sup_sha, run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                head_ref=main_tip,
            )
            self.assertIsNone(strat)


if __name__ == "__main__":
    unittest.main()
