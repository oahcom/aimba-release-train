"""Real-Git regression tests for Tier-1 Issue-Bundle conflict reconciliation (Mechanism 2)."""
from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from _release_train_issue_bundle import (
    _build_combined_bundle_tree,
    _same_issue_bundle_members,
    build_unified_atomic_units,
    collect_expected_atomic_units,
)
from release_train_convergence import enforce_replayed_pair_atomicity
from release_train_git_utils import (
    _try_reconcile_cherry_pick_conflict,
    replay_verified_commits,
)

REPO = "oahcom/AiMemoryBrainArchitecture"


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


def _init_repo(root: Path) -> Tuple[Path, str]:
    _git_ok(root, "init", "-b", "main")
    _git_ok(root, "config", "user.name", "tester")
    _git_ok(root, "config", "user.email", "tester@example.com")
    (root / "shared.txt").write_text("base-shared\n", encoding="utf-8")
    (root / "other.txt").write_text("base-other\n", encoding="utf-8")
    _git_ok(root, "add", "shared.txt", "other.txt")
    _git_ok(root, "commit", "-m", "chore: base")
    return root, _git_ok(root, "rev-parse", "HEAD")


def _make_verified_pr_item(
    sha: str,
    pr_number: int,
    issue_number: int,
    *,
    title: str = "",
    body: str = "",
    with_valid_evidence: bool = True,
) -> Dict[str, Any]:
    pr_title = title or f"fix: PR #{pr_number} (Refs #{issue_number})"
    pr_body = body or f"Remediates issue work.\n\nRefs #{issue_number}\n"
    item: Dict[str, Any] = {
        "commit": {"sha": sha},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "title": pr_title,
            "body": pr_body,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "labels": [],
            "closingIssuesReferences": [
                {
                    "number": issue_number,
                    "repository": {"nameWithOwner": REPO},
                }
            ],
        },
    }
    if with_valid_evidence:
        item["review_evidence"] = {
            "verified_head_sha": sha,
            "verified_pr_body_sha256": hashlib.sha256(pr_body.encode("utf-8")).hexdigest(),
        }
    return item


class TestIssueBundleConflictReconciliation(unittest.TestCase):
    def test_same_issue_bundle_later_patch_reconciles_conflict_without_supersedes_trailer(self) -> None:
        """Case 1: Same-issue later verified patch B (no Aimba-Supersedes-Commit) reconciles A's conflict."""
        with tempfile.TemporaryDirectory(prefix="art-mech2-case1-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-19")

            # PR A (Issue #500): edits shared.txt (will conflict with main) + adds from_a.txt
            (work / "shared.txt").write_text("pr-a-shared\n", encoding="utf-8")
            (work / "from_a.txt").write_text("from-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_a.txt")
            _git_ok(work, "commit", "-m", "feat: pr A (#101)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            # PR B (Issue #500, NO Aimba-Supersedes-Commit): reconciles shared.txt to main's value + adds from_b.txt
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "from_b.txt").write_text("from-b\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_b.txt")
            _git_ok(work, "commit", "-m", "fix: pr B follow-up (#102)")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            # Advance main with hotfix on shared.txt so cherry-picking A directly conflicts
            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: main hotfix on shared.txt")
            _git_ok(work, "checkout", "-b", "staging")

            item_a = _make_verified_pr_item(sha_a, 101, 500)
            item_b = _make_verified_pr_item(
                sha_b, 102, 500, body="Remediates: #101\n\nRefs #500\n",
            )
            bundled, deferred = build_unified_atomic_units([item_a, item_b], [], REPO)
            self.assertEqual(deferred, [])
            self.assertEqual(len(bundled), 2)
            self.assertEqual(bundled[0]["atomic_unit_id"], "unit:issue:500")
            self.assertEqual(bundled[1]["atomic_unit_id"], "unit:issue:500")

            run_git = lambda args: _git(work, *args)
            replayed, ejected = replay_verified_commits(
                bundled,
                run_git,
                convergence_ref="release/2026-12-19",
            )

            self.assertEqual(ejected, [])
            self.assertEqual([r["pr_number"] for r in replayed], [101, 102])
            self.assertEqual((work / "shared.txt").read_text(encoding="utf-8"), "main-hotfix-shared\n")
            self.assertEqual((work / "from_a.txt").read_text(encoding="utf-8"), "from-a\n")
            self.assertEqual((work / "from_b.txt").read_text(encoding="utf-8"), "from-b\n")
            combined_log = _git_ok(work, "rev-list", "main..staging").splitlines()
            self.assertEqual(len(combined_log), 1)
            self.assertTrue(all(r.get("combined_bundle_replay") for r in replayed))

    def test_same_issue_bundle_later_patch_failure_atomically_rolls_back_earlier_commit(self) -> None:
        """Case 2: If same-issue later patch B fails/is ejected, A and earlier bundle siblings roll back atomically."""
        with tempfile.TemporaryDirectory(prefix="art-mech2-case2-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-19")

            # PR A0 (Issue #600): clean earlier sibling in the same bundle
            (work / "from_a0.txt").write_text("from-a0\n", encoding="utf-8")
            _git_ok(work, "add", "from_a0.txt")
            _git_ok(work, "commit", "-m", "feat: pr A0 (#200)")
            sha_a0 = _git_ok(work, "rev-parse", "HEAD")

            # PR A (Issue #600): conflicts on shared.txt + adds from_a.txt
            (work / "shared.txt").write_text("pr-a-shared\n", encoding="utf-8")
            (work / "from_a.txt").write_text("from-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_a.txt")
            _git_ok(work, "commit", "-m", "feat: pr A (#201)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            # PR B (Issue #600): aligns shared.txt to main, but conflicts on other.txt -> will fail replay
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "other.txt").write_text("pr-b-other-conflict\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "other.txt")
            _git_ok(work, "commit", "-m", "fix: pr B (#202)")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            # PR C (unrelated Issue #700): clean commit that must still survive
            (work / "clean_c.txt").write_text("clean-c\n", encoding="utf-8")
            _git_ok(work, "add", "clean_c.txt")
            _git_ok(work, "commit", "-m", "feat: pr C (#203)")
            sha_c = _git_ok(work, "rev-parse", "HEAD")

            # Advance main on BOTH shared.txt and other.txt
            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "other.txt").write_text("main-hotfix-other\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "other.txt")
            _git_ok(work, "commit", "-m", "fix: main hotfixes")
            _git_ok(work, "checkout", "-b", "staging")

            items = [
                _make_verified_pr_item(sha_a0, 200, 600),
                _make_verified_pr_item(sha_a, 201, 600),
                _make_verified_pr_item(sha_b, 202, 600),
                _make_verified_pr_item(sha_c, 203, 700),
            ]
            bundled, deferred = build_unified_atomic_units(items, [], REPO)
            self.assertEqual(deferred, [])
            expected_units = collect_expected_atomic_units(bundled)
            self.assertIn("unit:issue:600", expected_units)

            run_git = lambda args: _git(work, *args)
            replayed, ejected = replay_verified_commits(
                bundled,
                run_git,
                convergence_ref="release/2026-12-19",
            )

            # A was reconciled via B, B failed on other.txt -> A must be rolled back (supersedes_commit_not_replayed)
            replayed_prs = [r["pr_number"] for r in replayed]
            self.assertNotIn(201, replayed_prs)
            self.assertNotIn(202, replayed_prs)
            self.assertIn(203, replayed_prs)
            self.assertFalse((work / "from_a.txt").exists())
            self.assertEqual((work / "shared.txt").read_text(encoding="utf-8"), "main-hotfix-shared\n")
            self.assertEqual((work / "other.txt").read_text(encoding="utf-8"), "main-hotfix-other\n")
            ejected_by_pr = {e["number"]: e["reason"] for e in ejected}
            self.assertEqual(ejected_by_pr.get(201), "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual(ejected_by_pr.get(202), "cherry_pick_conflict_after_main_hotfix")

            # Tier-1 atomic unit rollback must also roll back A0 (PR #200) via atomic_unit_sibling_failed_rollback
            final_replayed, extra_ejections, changed = enforce_replayed_pair_atomicity(
                replayed,
                ejected,
                expected_units=expected_units,
            )
            self.assertTrue(changed)
            self.assertEqual([r["pr_number"] for r in final_replayed], [203])
            self.assertEqual(
                [(e["number"], e["reason"]) for e in extra_ejections],
                [(200, "atomic_unit_sibling_failed_rollback:unit:issue:600")],
            )

    def test_different_issue_bundle_later_commit_cannot_reconcile_conflict(self) -> None:
        """Case 3: An unrelated later commit from a different issue cannot reconcile A's conflict."""
        with tempfile.TemporaryDirectory(prefix="art-mech2-case3-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-19")

            # PR A (Issue #500): conflicts on shared.txt + adds from_a.txt
            (work / "shared.txt").write_text("pr-a-shared\n", encoding="utf-8")
            (work / "from_a.txt").write_text("from-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_a.txt")
            _git_ok(work, "commit", "-m", "feat: pr A (#301)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            # PR B (DIFFERENT Issue #999, no Aimba-Supersedes-Commit): touches shared.txt + adds from_b.txt
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "from_b.txt").write_text("from-b\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_b.txt")
            _git_ok(work, "commit", "-m", "fix: unrelated pr B (#302)")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: main hotfix")
            _git_ok(work, "checkout", "-b", "staging")

            item_a = _make_verified_pr_item(sha_a, 301, 500)
            item_b = _make_verified_pr_item(sha_b, 302, 999)
            bundled, deferred = build_unified_atomic_units([item_a, item_b], [], REPO)
            self.assertEqual(deferred, [])
            self.assertEqual(bundled[0]["atomic_unit_id"], "unit:issue:500")
            self.assertEqual(bundled[1]["atomic_unit_id"], "unit:issue:999")

            run_git = lambda args: _git(work, *args)
            replayed, ejected = replay_verified_commits(
                bundled,
                run_git,
                convergence_ref="release/2026-12-19",
            )

            self.assertEqual([r["pr_number"] for r in replayed], [302])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 301)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertFalse((work / "from_a.txt").exists())
            self.assertEqual((work / "from_b.txt").read_text(encoding="utf-8"), "from-b\n")


    def test_unverified_or_retroactive_same_issue_patch_cannot_reconcile_conflict(self) -> None:
        """Negative: unverified or retroactive-attestation B in same issue bundle cannot reconcile A."""
        with tempfile.TemporaryDirectory(prefix="art-mech2-neg-unver-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-19")

            (work / "shared.txt").write_text("pr-a-shared\n", encoding="utf-8")
            (work / "from_a.txt").write_text("from-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_a.txt")
            _git_ok(work, "commit", "-m", "feat: pr A (#401)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "from_b.txt").write_text("from-b\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_b.txt")
            _git_ok(work, "commit", "-m", "fix: pr B (#402)")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: main hotfix")
            _git_ok(work, "checkout", "-b", "staging")

            for mode in ("missing_evidence", "retroactive"):
                with self.subTest(mode=mode):
                    _git_ok(work, "reset", "--hard", "main")
                    item_a = _make_verified_pr_item(sha_a, 401, 800)
                    item_b = _make_verified_pr_item(
                        sha_b, 402, 800, with_valid_evidence=(mode != "missing_evidence"),
                    )
                    if mode == "retroactive":
                        item_b["review_evidence"]["verified_via"] = "retroactive_attestation"
                    bundled, deferred = build_unified_atomic_units([item_a, item_b], [], REPO)
                    self.assertEqual(deferred, [])
                    replayed, ejected = replay_verified_commits(
                        bundled, lambda args: _git(work, *args), convergence_ref="release/2026-12-19",
                    )
                    self.assertNotIn(401, [r["pr_number"] for r in replayed])
                    self.assertEqual(
                        {e["number"]: e["reason"] for e in ejected}.get(401),
                        "cherry_pick_conflict_after_main_hotfix",
                    )
                    self.assertFalse((work / "from_a.txt").exists())

    def test_partial_unmerged_path_coverage_cannot_reconcile_conflict(self) -> None:
        """Negative: same-issue B that only modifies one of two conflicting paths cannot reconcile A."""
        with tempfile.TemporaryDirectory(prefix="art-mech2-neg-partial-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-19")

            (work / "shared.txt").write_text("pr-a-shared\n", encoding="utf-8")
            (work / "other.txt").write_text("pr-a-other\n", encoding="utf-8")
            (work / "from_a.txt").write_text("from-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "other.txt", "from_a.txt")
            _git_ok(work, "commit", "-m", "feat: pr A (#501)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            # B aligns shared.txt only; does NOT touch other.txt
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "from_b.txt").write_text("from-b\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_b.txt")
            _git_ok(work, "commit", "-m", "fix: pr B partial (#502)")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "other.txt").write_text("main-hotfix-other\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "other.txt")
            _git_ok(work, "commit", "-m", "fix: main hotfixes")
            _git_ok(work, "checkout", "-b", "staging")

            item_a = _make_verified_pr_item(sha_a, 501, 850)
            item_b = _make_verified_pr_item(sha_b, 502, 850)
            bundled, deferred = build_unified_atomic_units([item_a, item_b], [], REPO)
            self.assertEqual(deferred, [])
            replayed, ejected = replay_verified_commits(
                bundled, lambda args: _git(work, *args), convergence_ref="release/2026-12-19",
            )
            self.assertNotIn(501, [r["pr_number"] for r in replayed])
            self.assertEqual(
                {e["number"]: e["reason"] for e in ejected}.get(501),
                "cherry_pick_conflict_after_main_hotfix",
            )
            self.assertFalse((work / "from_a.txt").exists())

    def test_self_match_and_malformed_bundle_ids_rejected(self) -> None:
        """Negative: _same_issue_bundle_members rejects self-match and malformed bundle IDs."""
        sha_a = "a" * 40
        sha_b = "b" * 40
        base_a: Dict[str, Any] = {
            "commit": {"sha": sha_a},
            "pr_number": 601,
            "atomic_unit_id": "unit:issue:900",
            "issue_bundle_id": "issue:900",
            "issue_bundle_issues": [900],
        }
        valid_b: Dict[str, Any] = {
            "commit": {"sha": sha_b},
            "pr_number": 602,
            "atomic_unit_id": "unit:issue:900",
            "issue_bundle_id": "issue:900",
            "issue_bundle_issues": [900],
        }
        always_ok = lambda _item, _sha: True

        self.assertEqual(_same_issue_bundle_members(base_a, [base_a], always_ok), [])
        for bad_patch in (
            {"atomic_unit_id": "unit:solo:pr:601"},
            {"issue_bundle_id": "bad:900"},
            {"issue_bundle_issues": []},
        ):
            cur = {**base_a, **bad_patch}
            later = {**valid_b, **bad_patch}
            with self.subTest(bad_patch=bad_patch):
                self.assertEqual(_same_issue_bundle_members(cur, [later], always_ok), [])

    def test_missing_ancestor_never_reconciled_for_same_issue_bundle(self) -> None:
        """Negative: missing_ancestor=True short-circuits before same-issue reconciliation."""
        sha_a = "a" * 40
        sha_b = "b" * 40
        item_a = _make_verified_pr_item(sha_a, 701, 950)
        item_b = _make_verified_pr_item(sha_b, 702, 950)
        bundled, deferred = build_unified_atomic_units([item_a, item_b], [], REPO)
        self.assertEqual(deferred, [])
        calls: List[Sequence[str]] = []

        def recording_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
            calls.append(args)
            return subprocess.CompletedProcess(list(args), 0, "", "")

        res = _try_reconcile_cherry_pick_conflict(
            sha_a, {"shared.txt"}, [bundled[1]], "release/2026-12-19", recording_git,
            missing_ancestor=True, current_item=bundled[0],
        )
        self.assertIsNone(res)
        self.assertEqual(calls, [])


    def test_dependent_patch_b_preserves_a_hunk_in_combined_net_diff(self) -> None:
        """Issue #412 / #407: B depends on A's new file; combined A+B preserves both hunks on main."""
        with tempfile.TemporaryDirectory(prefix="art-412-dep-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-19")
            (work / "shared.txt").write_text("pr-a-shared\n", encoding="utf-8")
            (work / "dep.txt").write_text("a-base\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "dep.txt")
            _git_ok(work, "commit", "-m", "feat: pr A (#801)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            (work / "dep.txt").write_text("a-base\nb-on-top-of-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "dep.txt")
            _git_ok(work, "commit", "-m", "fix: pr B depends on A (#802)")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-hotfix-shared\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: main hotfix")
            _git_ok(work, "checkout", "-b", "staging")

            item_a = _make_verified_pr_item(sha_a, 801, 555)
            item_b = _make_verified_pr_item(sha_b, 802, 555)
            bundled, _ = build_unified_atomic_units([item_a, item_b], [], REPO)
            replayed, ejected = replay_verified_commits(
                bundled, lambda args: _git(work, *args), convergence_ref="release/2026-12-19",
            )
            self.assertEqual(ejected, [])
            self.assertEqual([r["pr_number"] for r in replayed], [801, 802])
            self.assertEqual((work / "shared.txt").read_text(encoding="utf-8"), "main-hotfix-shared\n")
            self.assertEqual((work / "dep.txt").read_text(encoding="utf-8"), "a-base\nb-on-top-of-a\n")

    def test_one_line_unrelated_edit_b_cannot_drop_a_conflicting_hunk(self) -> None:
        """P1-2: 1-line edit B touching the same file must NOT silently drop A's conflicting hunk via 'ours'."""
        with tempfile.TemporaryDirectory(prefix="art-412-1line-") as td:
            work, _ = _init_repo(Path(td))
            initial = "\n".join(f"line-{i}" for i in range(1, 21)) + "\n"
            (work / "shared.txt").write_text(initial, encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "chore: seed multi-line shared.txt")
            _git_ok(work, "checkout", "-b", "release/2026-12-19")

            a_lines = initial.splitlines()
            a_lines[0] = "pr-a-line-1"
            (work / "shared.txt").write_text("\n".join(a_lines) + "\n", encoding="utf-8")
            (work / "from_a.txt").write_text("from-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_a.txt")
            _git_ok(work, "commit", "-m", "feat: pr A (#811)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            b_lines = list(a_lines)
            b_lines[19] = "pr-b-line-20"
            (work / "shared.txt").write_text("\n".join(b_lines) + "\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: 1-line edit B (#812)")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            _git_ok(work, "checkout", "main")
            m_lines = initial.splitlines()
            m_lines[0] = "main-line-1"
            (work / "shared.txt").write_text("\n".join(m_lines) + "\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: main line 1")
            _git_ok(work, "checkout", "-b", "staging")

            item_a = _make_verified_pr_item(sha_a, 811, 556)
            item_b = _make_verified_pr_item(sha_b, 812, 556)
            bundled, _ = build_unified_atomic_units([item_a, item_b], [], REPO)
            replayed, ejected = replay_verified_commits(
                bundled, lambda args: _git(work, *args), convergence_ref="release/2026-12-19",
            )
            self.assertNotIn(811, [r["pr_number"] for r in replayed])
            self.assertEqual({e["number"]: e["reason"] for e in ejected}.get(811), "cherry_pick_conflict_after_main_hotfix")
            self.assertFalse((work / "from_a.txt").exists())

    def test_undigested_bundle_metadata_rejected_by_reconciler(self) -> None:
        """P1-2: Missing or mismatched verified_pr_body_sha256 rejects bundle reconciliation."""
        sha_a = "a" * 40
        sha_b = "b" * 40
        item_a = _make_verified_pr_item(sha_a, 821, 557)
        item_b = _make_verified_pr_item(sha_b, 822, 557)
        item_a["atomic_unit_id"] = item_b["atomic_unit_id"] = "unit:issue:557"
        item_a["issue_bundle_id"] = item_b["issue_bundle_id"] = "issue:557"
        item_a["issue_bundle_issues"] = item_b["issue_bundle_issues"] = [557]
        item_b["review_evidence"]["verified_pr_body_sha256"] = "0" * 64
        self.assertEqual(_same_issue_bundle_members(item_a, [item_b], lambda _it, _s: True), [])

    def test_unclosed_supersedes_html_marker_fails_closed(self) -> None:
        """P2-2: collect_squash_preserved_markers fails closed on unclosed aimba-supersedes-commit."""
        from scripts.ci._release_train_issue_bundle import collect_squash_preserved_markers
        with tempfile.TemporaryDirectory(prefix="art-p22-") as td:
            work, _ = _init_repo(Path(td))
            base = _git_ok(work, "rev-parse", "HEAD")
            (work / "a.txt").write_text("x\n", encoding="utf-8")
            _git_ok(work, "add", "a.txt")
            _git_ok(work, "commit", "-m", "fix: bad\n\n<!-- aimba-supersedes-commit: abcdef123456")
            head = _git_ok(work, "rev-parse", "HEAD")
            with self.assertRaisesRegex(RuntimeError, "unclosed aimba-supersedes-commit"):
                collect_squash_preserved_markers(str(work), base, head)

    def test_multi_superseder_credit_requires_all_superseders_to_land(self) -> None:
        """P2-1: If victim A is credited to B1 and B2, eject_unbacked_supersedes_replays ejects A if either is missing."""
        from scripts.ci._release_train_conflict_reconciliation import (
            _record_supersedes_credit,
            eject_unbacked_supersedes_replays,
        )
        sha_a, sha_b1, sha_b2 = "1" * 40, "2" * 40, "3" * 40
        credit: Dict[str, Any] = {}
        _record_supersedes_credit(credit, sha_a, sha_b1)
        _record_supersedes_credit(credit, sha_a, sha_b2)
        self.assertEqual(credit[sha_a], {sha_b1, sha_b2})
        replayed = [{"pr_number": 901, "commit": {"sha": sha_a}}, {"pr_number": 902, "commit": {"sha": sha_b1}}]
        ejected: List[Dict[str, Any]] = []
        removed = eject_unbacked_supersedes_replays(replayed, ejected, credit, {sha_a, sha_b1})
        self.assertEqual(removed, {sha_a})
        self.assertEqual([r["pr_number"] for r in replayed], [902])

    def test_supersedes_prompt_binding_rejects_unbound_claim(self) -> None:
        """P0: validate_supersedes_prompt_bindings rejects claims absent from the verified reviewer prompt."""
        from scripts.ci.release_train_receipt_ledger import validate_supersedes_prompt_bindings
        victim = "deadbeef" * 5
        ok, err = validate_supersedes_prompt_bindings(f"Review PR #123 for {REPO}", [victim], role="reviewer_1", sid="s1")
        self.assertFalse(ok)
        self.assertIn(victim, err)
        ok2, _ = validate_supersedes_prompt_bindings(f"Review PR #123 supersedes {victim} for {REPO}", [victim], role="reviewer_1", sid="s1")
        self.assertTrue(ok2)

    def test_p0_1_build_combined_bundle_tree_never_smuggles_interleaved_x_or_drops_a(self) -> None:
        """#427 P0-1: base->A->X->B->C never smuggles X; forked base->A + base->Y->B->C never drops A."""
        with tempfile.TemporaryDirectory(prefix="art-427-p01-") as td:
            work, base = _init_repo(Path(td))
            # Case 1: linear with interleaved X: base -> A -> X -> B -> C
            _git_ok(work, "checkout", "-b", "linear", base)
            (work / "a.txt").write_text("from-A\n", encoding="utf-8")
            _git_ok(work, "add", "a.txt")
            _git_ok(work, "commit", "-m", "feat: A")
            sha_a = _git_ok(work, "rev-parse", "HEAD")
            (work / "x_unverified.txt").write_text("SMUGGLED-X\n", encoding="utf-8")
            _git_ok(work, "add", "x_unverified.txt")
            _git_ok(work, "commit", "-m", "unverified: X")
            (work / "b.txt").write_text("from-B\n", encoding="utf-8")
            _git_ok(work, "add", "b.txt")
            _git_ok(work, "commit", "-m", "feat: B")
            sha_b = _git_ok(work, "rev-parse", "HEAD")
            (work / "c.txt").write_text("from-C\n", encoding="utf-8")
            _git_ok(work, "add", "c.txt")
            _git_ok(work, "commit", "-m", "feat: C")
            sha_c = _git_ok(work, "rev-parse", "HEAD")

            tree_lin = _build_combined_bundle_tree(base, sha_a, [sha_b, sha_c], lambda args: _git(work, *args))
            self.assertIsNotNone(tree_lin)
            files_lin = set(_git_ok(work, "ls-tree", "--name-only", tree_lin).splitlines())
            self.assertTrue({"a.txt", "b.txt", "c.txt"}.issubset(files_lin))
            self.assertNotIn("x_unverified.txt", files_lin)

            # Case 2: forked history: base -> A and base -> Y -> B -> C
            _git_ok(work, "checkout", "-b", "fork-y", base)
            (work / "y_unverified.txt").write_text("SMUGGLED-Y\n", encoding="utf-8")
            _git_ok(work, "add", "y_unverified.txt")
            _git_ok(work, "commit", "-m", "unverified: Y")
            (work / "fb.txt").write_text("from-FB\n", encoding="utf-8")
            _git_ok(work, "add", "fb.txt")
            _git_ok(work, "commit", "-m", "feat: FB")
            sha_fb = _git_ok(work, "rev-parse", "HEAD")
            (work / "fc.txt").write_text("from-FC\n", encoding="utf-8")
            _git_ok(work, "add", "fc.txt")
            _git_ok(work, "commit", "-m", "feat: FC")
            sha_fc = _git_ok(work, "rev-parse", "HEAD")

            tree_fork = _build_combined_bundle_tree(base, sha_a, [sha_fb, sha_fc], lambda args: _git(work, *args))
            self.assertIsNotNone(tree_fork)
            files_fork = set(_git_ok(work, "ls-tree", "--name-only", tree_fork).splitlines())
            self.assertTrue({"a.txt", "fb.txt", "fc.txt"}.issubset(files_fork))
            self.assertNotIn("y_unverified.txt", files_fork)

    def test_p1_combined_bundle_preserves_attestation_and_supersedes_markers_and_malformed_rejected(self) -> None:
        """P1: bundle combine preserves attestation/supersedes markers; malformed supersedes regex fails closed."""
        from scripts.ci._release_train_attestation_helpers import parse_supersedes_commit_refs
        valid_sha = "d" * 40
        self.assertEqual(parse_supersedes_commit_refs(f"Aimba-Supersedes-Commit: {valid_sha}"), frozenset({valid_sha}))
        self.assertEqual(parse_supersedes_commit_refs(f"Aimba-Supersedes-Commit: {valid_sha}, not-a-sha"), frozenset())
        self.assertEqual(parse_supersedes_commit_refs(f"<!-- aimba-supersedes-commit: {valid_sha}"), frozenset())
        self.assertEqual(parse_supersedes_commit_refs("Aimba-Supersedes-Commit:   "), frozenset())

        with tempfile.TemporaryDirectory(prefix="art-p1-markers-") as td:
            work, base = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-19")
            (work / "shared.txt").write_text("v1-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", f"feat: A\n\n<!-- aimba-retroactive-attestation: {valid_sha} -->\n")
            sha_a = _git_ok(work, "rev-parse", "HEAD")
            (work / "shared.txt").write_text("v2-b\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", f"fix: B\n\nAimba-Supersedes-Commit: {valid_sha}\n")
            sha_b = _git_ok(work, "rev-parse", "HEAD")
            _git_ok(work, "checkout", "main")
            from _release_train_issue_bundle import try_combine_same_issue_bundle_replay
            item_a = _make_verified_pr_item(sha_a, 911, 999)
            item_b = _make_verified_pr_item(sha_b, 912, 999)
            bundled, _ = build_unified_atomic_units([item_a, item_b], [], REPO)
            members = try_combine_same_issue_bundle_replay(
                bundled[0], [bundled[1]], lambda args: _git(work, *args),
                has_verified_evidence_fn=lambda _it, _s: True,
            )
            self.assertEqual(len(members or []), 1)
            msg = _git_ok(work, "show", "-s", "--format=%B", "HEAD")
            self.assertIn(f"<!-- aimba-retroactive-attestation: {valid_sha} -->", msg)
            self.assertIn(f"Aimba-Supersedes-Commit: {valid_sha}", msg)

if __name__ == "__main__":
    unittest.main()
