"""Real-git integration tests for Cluster B deadlock fixes (Issue #464).

Covers:
1. Multi-candidate supersedes selection: skips overlapping or post-cutoff earlier
   candidates and selects the first valid zero-overlap superseder; returns None
   (Fail-Closed) when all candidates overlap or are disallowed.
2. Main-landed superseder bypass: when a superseder has already landed on main,
   stale release-SHA merge-tree conflicts do not reject reconciliation, while
   unlanded superseders remain Fail-Closed under real git merge-tree.
3. Conflict detail & convergence baseline logging: reports accurate total conflict
   counts via _fmt_conflict_detail and _init_convergence_baseline.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import _release_train_conflict_reconciliation as cr
from _release_train_attested_replay import build_tail_supersedes_provider
from _release_train_conflict_reconciliation import (
    _fmt_conflict_detail,
    select_conflict_reconciliation_strategy,
)
from release_train_git_utils import (
    _extract_superseded_commit_refs,
    _init_convergence_baseline,
    _matches_commit_sha,
    merge_tree_conflicts,
    replay_verified_commits,
)

PRE_CUTOFF_TS = "2026-12-20T23:00:00Z"
POST_CUTOFF_TS = "2026-12-21T03:00:00Z"


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _git_ok(cwd: Path, *args: str) -> str:
    proc = _git(cwd, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(root: Path, files: Dict[str, str]) -> str:
    _git_ok(root, "init", "-b", "main")
    _git_ok(root, "config", "user.name", "tester")
    _git_ok(root, "config", "user.email", "tester@example.com")
    for rel, content in files.items():
        (root / rel).write_text(content, encoding="utf-8")
    _git_ok(root, "add", *files.keys())
    _git_ok(root, "commit", "-m", "chore: base")
    return _git_ok(root, "rev-parse", "HEAD")


def _commit(root: Path, files: Dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        (root / rel).write_text(content, encoding="utf-8")
    _git_ok(root, "add", *files.keys())
    _git_ok(root, "commit", "-m", msg)
    return _git_ok(root, "rev-parse", "HEAD")


def _make_item(
    sha: str,
    pr_number: int,
    *,
    body: str = "Fix body",
    combine_with: Sequence[str] = (),
    supersedes: Sequence[str] = (),
    with_body_digest: bool = True,
    tampered_digest: bool = False,
    created_at: str = POST_CUTOFF_TS,
) -> Dict[str, Any]:
    review_ev: Dict[str, Any] = {"verified_head_sha": sha}
    if with_body_digest:
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        review_ev["verified_pr_body_sha256"] = ("0" * 64) if tampered_digest else digest
    if combine_with:
        review_ev["combine_with_commits"] = list(combine_with)
    if supersedes:
        review_ev["supersedes_commits"] = list(supersedes)
    return {
        "commit": {"sha": sha},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "title": f"fix: PR #{pr_number}",
            "body": body,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "state": "MERGED",
            "createdAt": created_at,
            "mergedAt": created_at,
        },
        "review_evidence": review_ev,
    }


class TestRootCauseAMultiCandidateSupersedes(unittest.TestCase):
    """Real git merge-tree tests for Root Cause A (first-match superseder shadowing)."""

    def test_skips_overlapping_first_superseder_and_selects_zero_overlap_second(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-rca-second-") as td:
            repo = Path(td)
            base = _init_repo(repo, {"f1.txt": "b1\n", "f2.txt": "b2\n", "f3.txt": "b3\n"})
            _git_ok(repo, "checkout", "-b", "release/2026-12-20", base)
            # Commit A (#4027-like): conflicts on 3 files with main
            sha_a = _commit(
                repo,
                {"f1.txt": "a1\n", "f2.txt": "a2\n", "f3.txt": "a3\n", "keep_a.txt": "ka\n"},
                "feat: legacy A (#4027)",
            )
            cut_sha = _commit(repo, {"mid.txt": "mid\n"}, "feat: mid (#4100)")
            # Earlier superseder S1 (#4329-like): declares supersedes A but still conflicts on all 3 files
            sha_s1 = _commit(
                repo,
                {"f1.txt": "s1-1\n", "f2.txt": "s1-2\n", "f3.txt": "s1-3\n", "s1.txt": "1\n"},
                f"fix: partial S1 (#4329)\n\nAimba-Supersedes-Commit: {sha_a}",
            )
            # Later superseder S2 (#4377-like): declares supersedes A and matches main on all 3 files (overlap=0)
            sha_s2 = _commit(
                repo,
                {"f1.txt": "m1\n", "f2.txt": "m2\n", "f3.txt": "m3\n", "s2.txt": "2\n"},
                f"fix: full S2 (#4377)\n\nAimba-Supersedes-Commit: {sha_a}",
            )
            # Diverge main on f1/f2/f3
            _git_ok(repo, "checkout", "main")
            _commit(repo, {"f1.txt": "m1\n", "f2.txt": "m2\n", "f3.txt": "m3\n"}, "hotfix: main")

            item_a = _make_item(sha_a, 4027, created_at=PRE_CUTOFF_TS)
            item_mid = _make_item(cut_sha, 4100, created_at=PRE_CUTOFF_TS)
            item_s1 = _make_item(sha_s1, 4329, supersedes=[sha_a], created_at=PRE_CUTOFF_TS)
            item_s2 = _make_item(sha_s2, 4377, supersedes=[sha_a], created_at=PRE_CUTOFF_TS)

            provider = build_tail_supersedes_provider(
                [sha_a, cut_sha, sha_s1, sha_s2],
                set(),
                [item_a, item_mid],
                lambda shas: ([it for it in (item_s1, item_s2) if it["commit"]["sha"] in shas], []),
                full_convergence_ref="refs/heads/release/2026-12-20",
            )
            run_git = lambda args: _git(repo, *args)

            # Direct strategy check: S1 has 3-file overlap -> skipped; S2 has 0 overlap -> selected
            credit: Dict[str, Any] = {}
            pulled: List[Dict[str, Any]] = []
            strategy = select_conflict_reconciliation_strategy(
                sha_a,
                {"f1.txt", "f2.txt", "f3.txt"},
                [item_mid],
                cut_sha,
                run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                supersedes_credit_out=credit,
                external_later_items_fn=provider,
                pulled_superseder_out=pulled,
            )
            self.assertEqual(strategy, "ours")
            self.assertEqual(credit.get(sha_a.lower()), {sha_s2})
            self.assertEqual([it["pr_number"] for it in pulled], [4377])

            # End-to-end real git replay_verified_commits: A reconciled via S2, S2 pulled and landed
            replayed, ejected = replay_verified_commits(
                [item_a, item_mid],
                run_git,
                convergence_ref=cut_sha,
                external_later_items_fn=provider,
                commit_order={s.lower(): i for i, s in enumerate([sha_a, cut_sha, sha_s1, sha_s2])},
            )
            self.assertEqual(ejected, [])
            replayed_prs = [it["pr_number"] for it in replayed]
            self.assertIn(4027, replayed_prs)
            self.assertIn(4377, replayed_prs)
            self.assertNotIn(4329, replayed_prs)
            self.assertTrue((repo / "s2.txt").exists())
            self.assertTrue((repo / "keep_a.txt").exists())

    def test_all_overlapping_or_disallowed_superseders_fail_closed_none(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-rca-failclosed-") as td:
            repo = Path(td)
            base = _init_repo(repo, {"f1.txt": "b1\n", "f2.txt": "b2\n"})
            _git_ok(repo, "checkout", "-b", "release/2026-12-20", base)
            sha_a = _commit(repo, {"f1.txt": "a1\n", "f2.txt": "a2\n"}, "feat: A (#5001)")
            cut_sha = _commit(repo, {"mid.txt": "m\n"}, "feat: mid (#5002)")
            # S1 still overlaps f1.txt
            sha_s1 = _commit(
                repo,
                {"f1.txt": "s1\n", "f2.txt": "m2\n"},
                f"fix: S1 (#5003)\n\nAimba-Supersedes-Commit: {sha_a}",
            )
            # S2 has 0 overlap on files, but is POST_CUTOFF (disallowed by cutoff)
            sha_s2 = _commit(
                repo,
                {"f1.txt": "m1\n", "f2.txt": "m2\n"},
                f"fix: S2 (#5004)\n\nAimba-Supersedes-Commit: {sha_a}",
            )
            _git_ok(repo, "checkout", "main")
            _commit(repo, {"f1.txt": "m1\n", "f2.txt": "m2\n"}, "hotfix: main")

            item_a = _make_item(sha_a, 5001, created_at=PRE_CUTOFF_TS)
            item_mid = _make_item(cut_sha, 5002, created_at=PRE_CUTOFF_TS)
            item_s1 = _make_item(sha_s1, 5003, supersedes=[sha_a], created_at=PRE_CUTOFF_TS)
            item_s2 = _make_item(sha_s2, 5004, supersedes=[sha_a], created_at=POST_CUTOFF_TS)

            provider = build_tail_supersedes_provider(
                [sha_a, cut_sha, sha_s1, sha_s2],
                set(),
                [item_a, item_mid],
                lambda shas: ([it for it in (item_s1, item_s2) if it["commit"]["sha"] in shas], []),
                full_convergence_ref="refs/heads/release/2026-12-20",
            )
            run_git = lambda args: _git(repo, *args)

            credit: Dict[str, Any] = {}
            pulled: List[Dict[str, Any]] = []
            strategy = select_conflict_reconciliation_strategy(
                sha_a,
                {"f1.txt", "f2.txt"},
                [item_mid],
                cut_sha,
                run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                supersedes_credit_out=credit,
                external_later_items_fn=provider,
                pulled_superseder_out=pulled,
            )
            self.assertIsNone(strategy)
            self.assertEqual(credit, {})
            self.assertEqual(pulled, [])



class TestMainLandedSupersederAndConflictTotal(unittest.TestCase):
    def test_main_landed_superseder_bypasses_stale_release_sha_merge_tree_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _init_repo(root, {"a.txt": "base\n", "other.txt": "base\n"})
            _git_ok(root, "checkout", "-b", "rel")
            victim_sha = _commit(root, {"a.txt": "victim\n"}, "victim (#100)")
            sup_rel_sha = _commit(
                root,
                {"a.txt": "fixed\n", "other.txt": "rel_other\n"},
                f"sup (#200)\n\nAimba-Supersedes-Commit: {victim_sha}",
            )
            _git_ok(root, "checkout", "main")
            _commit(
                root,
                {"a.txt": "main_hotfix\n", "other.txt": "main_other\n"},
                "main hotfix on a.txt and other.txt",
            )
            _commit(
                root,
                {"a.txt": "fixed_on_main\n", "other.txt": "main_other\n"},
                f"sup on main (#200)\n\n(cherry picked from commit {sup_rel_sha})",
            )
            # Build full_ref merging main with -X theirs so full_ref vs main is conflict-free
            _git_ok(root, "checkout", "-b", "rel_clean", "rel")
            _git_ok(root, "merge", "--no-edit", "-X", "theirs", "main")
            _git_ok(root, "checkout", "main")

            run_git = lambda args: _git(root, *args)
            full_conflict, full_files = merge_tree_conflicts("rel_clean", "main", run_git)
            self.assertEqual((full_conflict, full_files), (False, []))
            sup_conflict, sup_files = merge_tree_conflicts(sup_rel_sha, "main", run_git)
            self.assertTrue(sup_conflict)
            self.assertIn("a.txt", sup_files)

            sup_item = _make_item(sup_rel_sha, 200, supersedes=[victim_sha], created_at=PRE_CUTOFF_TS)
            sup_item["supersedes_already_landed_on_main"] = True

            def _ext_landed(_s: str) -> List[Dict[str, Any]]:
                return [sup_item]

            _ext_landed.full_convergence_ref = "rel_clean"  # type: ignore[attr-defined]

            credit: Dict[str, Any] = {}
            selected = cr.select_conflict_reconciliation_strategy(
                sha=victim_sha,
                unmerged_files={"a.txt"},
                current_item={"commit": {"sha": victim_sha}, "pr_number": 100},
                later_items=[],
                convergence_ref=victim_sha,
                head_ref="main",
                run_git=run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                external_later_items_fn=_ext_landed,
                supersedes_credit_out=credit,
            )
            self.assertEqual(selected, "ours")
            self.assertIn(f"main:{sup_rel_sha.lower()}", credit.get(victim_sha, set()))

            sup_item_unlanded = _make_item(sup_rel_sha, 200, supersedes=[victim_sha], created_at=PRE_CUTOFF_TS)
            sup_item_unlanded["supersedes_already_landed_on_main"] = False

            def _ext_unlanded(_s: str) -> List[Dict[str, Any]]:
                return [sup_item_unlanded]

            _ext_unlanded.full_convergence_ref = "rel_clean"  # type: ignore[attr-defined]

            selected_unlanded = cr.select_conflict_reconciliation_strategy(
                sha=victim_sha,
                unmerged_files={"a.txt"},
                current_item={"commit": {"sha": victim_sha}, "pr_number": 100},
                later_items=[],
                convergence_ref=victim_sha,
                head_ref="main",
                run_git=run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                external_later_items_fn=_ext_unlanded,
            )
            self.assertIsNone(selected_unlanded)

    def test_fmt_conflict_detail_and_baseline_conflict_total(self) -> None:
        self.assertEqual(_fmt_conflict_detail([]), "")
        self.assertEqual(_fmt_conflict_detail(["a.py", "b.py"]), ": a.py, b.py")
        self.assertEqual(
            _fmt_conflict_detail([f"f{i}.py" for i in range(5)]),
            ": f0.py, f1.py, f2.py, f3.py, f4.py",
        )
        self.assertEqual(
            _fmt_conflict_detail([f"f{i}.py" for i in range(12)]),
            ": f0.py, f1.py, f2.py, f3.py, f4.py (+7 more, total=12)",
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_files = {f"f{i}.txt": f"base_{i}\n" for i in range(6)}
            _init_repo(root, base_files)
            _git_ok(root, "checkout", "-b", "rel")
            _commit(root, {f"f{i}.txt": f"rel_{i}\n" for i in range(6)}, "rel changes")
            _git_ok(root, "checkout", "main")
            _commit(root, {f"f{i}.txt": f"main_{i}\n" for i in range(6)}, "main changes")

            run_git = lambda args: _git(root, *args)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                enabled, had_conflict, conflict_set, base_head = _init_convergence_baseline("rel", run_git)
            self.assertTrue(enabled)
            self.assertTrue(had_conflict)
            self.assertEqual(len(conflict_set), 6)
            self.assertTrue(base_head)
            self.assertIn("already conflicts on 6 files (", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
