"""Real-git integration and invariant tests for Cumulative Verified-Range Convergence."""
from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from scripts.ci._release_train_cumulative_convergence import (
    CUMULATIVE_CONVERGENCE_ENV_VAR,
    maybe_apply_cumulative_verified_range_convergence,
    parse_cumulative_convergence_max_commits,
    resolve_live_main_ref,
    select_verified_convergence_prefix,
    try_cumulative_verified_range_merge,
)
from scripts.ci._release_train_integration_sync import initialize_staging_branch
from scripts.ci.release_train_selection_replay import _initialize_and_top_up_staging_branch


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_run_git(cwd: Path):
    def _run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=60,
        )
    return _run


def _init_repo(root: Path) -> Tuple[Path, str]:
    repo = root / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "tester@example.com")
    _git(repo, "config", "user.name", "Tester")
    (repo / "shared.txt").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "chore: initial base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _commit_file(repo: Path, filename: str, content: str, msg: str) -> str:
    (repo / filename).write_text(content, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _verified_item(
    sha: str,
    pr_number: int,
    *,
    labels: Sequence[str] = (),
    comments: Sequence[str] = (),
    attested_by_pr: Optional[int] = None,
    atomic_unit_id: Optional[str] = None,
    closing_issues: Sequence[int] = (),
    repo_name: str = "oahcom/aimba-release-train",
) -> Dict[str, Any]:
    pr_meta: Dict[str, Any] = {
        "number": pr_number,
        "title": f"feat: pr #{pr_number}",
        "headRefOid": sha,
        "labels": [{"name": lbl} for lbl in labels],
        "comments": [{"body": c} for c in comments],
    }
    if closing_issues or repo_name != "oahcom/aimba-release-train":
        pr_meta["closingIssuesReferences"] = [
            {"number": int(num), "repository": {"nameWithOwner": repo_name}}
            for num in closing_issues
        ]
    item: Dict[str, Any] = {
        "commit": {"sha": sha, "subject": f"feat: pr #{pr_number}"},
        "pr_number": pr_number,
        "pr_meta": pr_meta,
    }
    if attested_by_pr is not None:
        item["attested_by_pr"] = attested_by_pr
    if atomic_unit_id is not None:
        item["atomic_unit_id"] = atomic_unit_id
    return item


class TestParseCumulativeConvergenceMaxCommits(unittest.TestCase):
    def test_valid_and_disabled_values(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(CUMULATIVE_CONVERGENCE_ENV_VAR, None)
            self.assertEqual(parse_cumulative_convergence_max_commits(), 0)
        self.assertEqual(parse_cumulative_convergence_max_commits(""), 0)
        self.assertEqual(parse_cumulative_convergence_max_commits("   "), 0)
        self.assertEqual(parse_cumulative_convergence_max_commits("0"), 0)
        self.assertEqual(parse_cumulative_convergence_max_commits("1"), 1)
        self.assertEqual(parse_cumulative_convergence_max_commits("500"), 500)
        with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "42"}):
            self.assertEqual(parse_cumulative_convergence_max_commits(), 42)

    def test_malformed_and_out_of_range_raise_value_error(self) -> None:
        for bad in ("-1", "+5", "abc", "501", "9999", "1.5", "10_0", "-0"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    parse_cumulative_convergence_max_commits(bad)


class TestSelectVerifiedConvergencePrefix(unittest.TestCase):
    def setUp(self) -> None:
        self.s1 = "1" * 40
        self.s2 = "2" * 40
        self.s3 = "3" * 40
        self.s4 = "4" * 40

    def test_unverified_hole_stops_prefix_before_hole(self) -> None:
        verified = {
            self.s1: _verified_item(self.s1, 101),
            self.s3: _verified_item(self.s3, 103),
        }
        prefix = select_verified_convergence_prefix(
            [self.s1, self.s2, self.s3],
            already_replayed_shas=set(),
            verified_by_sha=verified,
            blocking_shas={self.s2},
            max_commits=10,
        )
        self.assertIsNotNone(prefix)
        self.assertEqual([it["pr_number"] for it in prefix or ()], [101])

    def test_hard_labels_always_block_even_if_attested(self) -> None:
        for hard_label in ("do-not-merge", "needs-owner-triage", "owner-reject", "owner-rejected"):
            with self.subTest(hard_label=hard_label):
                verified = {
                    self.s1: _verified_item(self.s1, 101),
                    self.s2: _verified_item(self.s2, 102, labels=[hard_label], attested_by_pr=103),
                    self.s3: _verified_item(self.s3, 103),
                }
                prefix = select_verified_convergence_prefix(
                    [self.s1, self.s2, self.s3],
                    already_replayed_shas=set(),
                    verified_by_sha=verified,
                    max_commits=10,
                )
                self.assertEqual([it["pr_number"] for it in prefix or ()], [101])

        # Also verify aimba-owner-reject-isolation comment always blocks even when attested.
        verified_comment = {
            self.s1: _verified_item(self.s1, 101),
            self.s2: _verified_item(
                self.s2, 102,
                comments=["<!-- aimba-owner-reject-isolation: pr=#102 owner=gemini -->"],
                attested_by_pr=103,
            ),
            self.s3: _verified_item(self.s3, 103),
        }
        prefix_c = select_verified_convergence_prefix(
            [self.s1, self.s2, self.s3],
            already_replayed_shas=set(),
            verified_by_sha=verified_comment,
            max_commits=10,
        )
        self.assertEqual([it["pr_number"] for it in prefix_c or ()], [101])

    def test_attested_soft_ejection_allowed_while_unattested_blocks(self) -> None:
        # Unattested release-ejected blocks.
        verified_unattested = {
            self.s1: _verified_item(self.s1, 101),
            self.s2: _verified_item(self.s2, 102, labels=["release-ejected"]),
            self.s3: _verified_item(self.s3, 103),
        }
        prefix_blocked = select_verified_convergence_prefix(
            [self.s1, self.s2, self.s3],
            already_replayed_shas=set(),
            verified_by_sha=verified_unattested,
            max_commits=10,
        )
        self.assertEqual([it["pr_number"] for it in prefix_blocked or ()], [101])

        # Attested release-ejected with attestor PR inside prefix IS allowed.
        verified_attested = {
            self.s1: _verified_item(self.s1, 101),
            self.s2: _verified_item(self.s2, 102, labels=["release-ejected"], attested_by_pr=103),
            self.s3: _verified_item(self.s3, 103),
        }
        prefix_ok = select_verified_convergence_prefix(
            [self.s1, self.s2, self.s3],
            already_replayed_shas=set(),
            verified_by_sha=verified_attested,
            max_commits=10,
        )
        self.assertEqual([it["pr_number"] for it in prefix_ok or ()], [101, 102, 103])

    def test_split_atomic_unit_and_attested_pair_trimmed_at_boundary(self) -> None:
        # s2 and s4 share atomic_unit_id, s3 is unverified -> s2 must be trimmed back so only s1 remains.
        verified_unit = {
            self.s1: _verified_item(self.s1, 101, atomic_unit_id="unit:issue:500"),
            self.s2: _verified_item(self.s2, 102, atomic_unit_id="unit:issue:600"),
            self.s4: _verified_item(self.s4, 104, atomic_unit_id="unit:issue:600"),
        }
        prefix_unit = select_verified_convergence_prefix(
            [self.s1, self.s2, self.s3, self.s4],
            already_replayed_shas=set(),
            verified_by_sha=verified_unit,
            blocking_shas={self.s3},
            max_commits=10,
            expected_units={"unit:issue:600": frozenset({self.s2, self.s4})},
        )
        self.assertEqual([it["pr_number"] for it in prefix_unit or ()], [101])

        # s2 is attested by PR 104, s3 is unverified -> s2 is unpaired at boundary -> trimmed to [s1].
        verified_pair = {
            self.s1: _verified_item(self.s1, 101),
            self.s2: _verified_item(self.s2, 102, labels=["release-ejected"], attested_by_pr=104),
            self.s4: _verified_item(self.s4, 104),
        }
        prefix_pair = select_verified_convergence_prefix(
            [self.s1, self.s2, self.s3, self.s4],
            already_replayed_shas=set(),
            verified_by_sha=verified_pair,
            blocking_shas={self.s3},
            max_commits=10,
        )
        self.assertEqual([it["pr_number"] for it in prefix_pair or ()], [101])

    def test_missing_metadata_blocks_and_over_max_commits_returns_none(self) -> None:
        bad_meta = {"commit": {"sha": self.s2}, "pr_number": 102}
        prefix_meta = select_verified_convergence_prefix(
            [self.s1, self.s2],
            already_replayed_shas=set(),
            verified_by_sha={self.s1: _verified_item(self.s1, 101), self.s2: bad_meta},
            max_commits=10,
        )
        self.assertEqual([it["pr_number"] for it in prefix_meta or ()], [101])

        # Exceeding max_commits returns None fail-closed.
        verified_all = {
            self.s1: _verified_item(self.s1, 101),
            self.s2: _verified_item(self.s2, 102),
            self.s3: _verified_item(self.s3, 103),
        }
        self.assertIsNone(
            select_verified_convergence_prefix(
                [self.s1, self.s2, self.s3],
                already_replayed_shas=set(),
                verified_by_sha=verified_all,
                max_commits=2,
            )
        )


class TestCumulativeVerifiedRangeRealGit(unittest.TestCase):
    def _build_reconciled_conflict_repo(self, root: Path) -> Tuple[Path, str, str, str]:
        """Create real git repo: main hotfix conflicts with c1, but c2 reconciles cleanly."""
        repo, base_sha = _init_repo(root)
        # Release branch off base: c1 edits shared.txt line1, c2 reconciles shared.txt to match main hotfix + feature.
        _git(repo, "checkout", "-b", "release/2026-12-23", base_sha)
        c1 = _commit_file(repo, "shared.txt", "line1-rel-v1\nline2\nline3\n", "feat: c1 (#3945)")
        c2 = _commit_file(repo, "shared.txt", "line1-main-hotfix\nline2\nline3\nfeature-reconciled\n", "fix: reconcile c1 (#4153)")

        # Main receives a hotfix on line1 that conflicts with c1, and already matches c2's line1.
        _git(repo, "checkout", "main")
        main_hotfix_sha = _commit_file(repo, "shared.txt", "line1-main-hotfix\nline2\nline3\n", "hotfix: main line1")
        return repo, main_hotfix_sha, c1, c2

    def test_positive_convergence_after_main_hotfix_and_reconciling_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-pos-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            run_git = _make_run_git(repo)
            items = [_verified_item(c1, 3945), _verified_item(c2, 4153)]

            # Verify linear cherry-pick of c1 onto main_sha fails with cherry_pick_conflict_after_main_hotfix.
            staging_linear = "release-staging/linear-check"
            _, lin_replayed, lin_ejected = initialize_staging_branch(
                staging_linear, main_sha, items, run_git,
            )
            self.assertEqual(lin_ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual(lin_ejected[0]["commit"], c1)

            # Now run through _initialize_and_top_up_staging_branch with env var enabled.
            staging_branch = "release-staging/cumconv"
            ejected_out: List[Dict[str, Any]] = []
            eject_calls: List[Any] = []
            batch_state: Dict[str, Any] = {}
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "50"}):
                with contextlib.redirect_stderr(stderr_buf):
                    new_head, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                        gh=None,
                        tmpdir=str(repo),
                        main_sha=main_sha,
                        today_branch="release/2026-12-23",
                        staging_branch=staging_branch,
                        integration_ref="release/2026-12-23",
                        cut_sha=None,
                        partial_batch=False,
                        raw_commit_shas=[c1, c2],
                        already_replayed_shas=set(),
                        commit_shas=[c1, c2],
                        commit_shas_count=2,
                        verified_integrated=list(items),
                        unverified_integrated=[],
                        isolated_unverified=[],
                        effective_max=30,
                        isolate_unverified=True,
                        ejected=ejected_out,
                        batch_state=batch_state,
                        run_audit_fn=lambda shas: ([], []),
                        initialize_staging_branch_fn=initialize_staging_branch,
                        eject_replay_failures_fn=lambda _gh, ej, _br, **_kw: eject_calls.extend(ej),
                    )

            self.assertEqual(replay_ej, [])
            self.assertEqual(eject_calls, [])
            self.assertEqual(len(replayed), 2)
            self.assertEqual([r["pr_number"] for r in replayed], [3945, 4153])
            self.assertTrue(all(r["replayed_sha"] == new_head for r in replayed))
            self.assertEqual(_git(repo, "rev-parse", staging_branch), new_head)
            # Single-parent commit on top of main_sha.
            parents = _git(repo, "rev-list", "--parents", "-n", "1", new_head).split()[1:]
            self.assertEqual(parents, [main_sha])
            # Exact reconciled file content.
            self.assertEqual(
                _git(repo, "show", f"{new_head}:shared.txt"),
                "line1-main-hotfix\nline2\nline3\nfeature-reconciled",
            )
            # Footers for every commit in prefix_items.
            commit_msg = _git(repo, "show", "-s", "--format=%B", new_head)
            self.assertIn(f"(cherry picked from commit {c1})", commit_msg)
            self.assertIn(f"(cherry picked from commit {c2})", commit_msg)
            # Structured log emitted.
            self.assertIn("[release-train] event=cumulative_verified_range_converged count=2", stderr_buf.getvalue())
            self.assertTrue(batch_state.get("cumulative_verified_range_converged"))

    def test_mid_batch_main_drift_aborts_fail_closed_without_mutating_staging(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-drift-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            staging_branch = "release-staging/drift-test"
            _git(repo, "branch", staging_branch, main_sha)
            real_run_git = _make_run_git(repo)
            drifted = False

            def drifting_run_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                nonlocal drifted
                res = real_run_git(args)
                # Simulate main advancing right after commit-tree, before checkout -B.
                if not drifted and "commit-tree" in args and res.returncode == 0:
                    drifted = True
                    _git(repo, "checkout", "main")
                    _commit_file(repo, "drift.txt", "drifted\n", "hotfix: concurrent main push")
                return res

            result = try_cumulative_verified_range_merge(
                staging_branch,
                main_sha,
                [_verified_item(c1, 3945), _verified_item(c2, 4153)],
                drifting_run_git,
                expected_main_sha="refs/heads/main",
            )
            self.assertIsNone(result)
            self.assertTrue(drifted)
            # staging_branch must remain untouched at original main_sha.
            self.assertEqual(_git(repo, "rev-parse", staging_branch), main_sha)

    def test_real_merge_tree_conflict_returns_none_and_preserves_linear_ejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-conflict-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _git(repo, "checkout", "-b", "release/2026-12-23", base_sha)
            c1 = _commit_file(repo, "shared.txt", "line1-rel-incompatible\nline2\nline3\n", "feat: c1 (#5001)")
            _git(repo, "checkout", "main")
            main_sha = _commit_file(repo, "shared.txt", "line1-main-incompatible\nline2\nline3\n", "hotfix: main")

            staging_branch = "release-staging/conflict-test"
            items = [_verified_item(c1, 5001)]
            ejected_out: List[Dict[str, Any]] = []
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "50"}):
                head, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                    gh=None,
                    tmpdir=str(repo),
                    main_sha=main_sha,
                    today_branch="release/2026-12-23",
                    staging_branch=staging_branch,
                    integration_ref="release/2026-12-23",
                    cut_sha=None,
                    partial_batch=False,
                    raw_commit_shas=[c1],
                    already_replayed_shas=set(),
                    commit_shas=[c1],
                    commit_shas_count=1,
                    verified_integrated=list(items),
                    unverified_integrated=[],
                    isolated_unverified=[],
                    effective_max=30,
                    isolate_unverified=True,
                    ejected=ejected_out,
                    batch_state={},
                    run_audit_fn=lambda shas: ([], []),
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                )
            self.assertEqual(head, main_sha)
            self.assertEqual(replayed, [])
            self.assertEqual(len(replay_ej), 1)
            self.assertEqual(replay_ej[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual(replay_ej[0]["commit"], c1)

    def test_rollback_atomicity_resets_staging_branch_to_exact_main_sha(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-rollback-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            staging_branch = "release-staging/rollback-test"
            # Start staging_branch on c1 (a different commit than main_sha) to prove rollback resets to main_sha.
            _git(repo, "checkout", "-B", staging_branch, c1)
            real_run_git = _make_run_git(repo)
            checkout_count = 0

            def failing_checkout_run_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                nonlocal checkout_count
                if args and args[0] == "checkout":
                    checkout_count += 1
                    if checkout_count == 1:
                        # Perform checkout, then simulate post-checkout error (non-zero returncode).
                        real_run_git(args)
                        return subprocess.CompletedProcess(list(args), 1, "", "simulated checkout failure")
                return real_run_git(args)

            result = try_cumulative_verified_range_merge(
                staging_branch,
                main_sha,
                [_verified_item(c1, 3945), _verified_item(c2, 4153)],
                failing_checkout_run_git,
                expected_main_sha=main_sha,
            )
            self.assertIsNone(result)
            self.assertEqual(checkout_count, 2)
            self.assertEqual(_git(repo, "rev-parse", staging_branch), main_sha)
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), main_sha)

    def test_maybe_apply_main_ref_drift_aborts_fail_closed_and_keeps_staging_intact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-wire-drift-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            staging_branch = "release-staging/wire-drift-test"
            _git(repo, "branch", staging_branch, main_sha)
            real_run_git = _make_run_git(repo)
            items = [_verified_item(c1, 3945), _verified_item(c2, 4153)]
            initial_ejections = [
                {"number": 3945, "commit": c1, "reason": "cherry_pick_conflict_after_main_hotfix"},
            ]
            drifted = False

            def drifting_run_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                nonlocal drifted
                res = real_run_git(args)
                if not drifted and "commit-tree" in args and res.returncode == 0:
                    drifted = True
                    _git(repo, "checkout", "main")
                    _commit_file(repo, "wire_drift.txt", "drifted\n", "hotfix: concurrent main push")
                return res

            live_ref = resolve_live_main_ref(real_run_git)
            self.assertEqual(live_ref, "refs/heads/main")
            batch_state: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "50"}):
                base_after, replayed_after, ej_after = maybe_apply_cumulative_verified_range_convergence(
                    staging_branch, main_sha, [c1, c2], set(), main_sha, [], list(initial_ejections),
                    run_git=drifting_run_git,
                    prepared_before_truncation=items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state=batch_state,
                    main_ref=live_ref,
                )
            self.assertTrue(drifted)
            self.assertEqual(base_after, main_sha)
            self.assertEqual(replayed_after, [])
            self.assertEqual(ej_after, initial_ejections)
            self.assertNotIn("cumulative_verified_range_converged", batch_state)
            self.assertEqual(_git(repo, "rev-parse", staging_branch), main_sha)

            # Pre-existing mismatch between drifted main_ref and stale main_sha also aborts fail-closed.
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "50"}):
                base_stale, replayed_stale, ej_stale = maybe_apply_cumulative_verified_range_convergence(
                    staging_branch, main_sha, [c1, c2], set(), main_sha, [], list(initial_ejections),
                    run_git=real_run_git,
                    prepared_before_truncation=items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state={},
                    main_ref=resolve_live_main_ref(real_run_git),
                )
            self.assertEqual(base_stale, main_sha)
            self.assertEqual(replayed_stale, [])
            self.assertEqual(ej_stale, initial_ejections)
            self.assertEqual(_git(repo, "rev-parse", staging_branch), main_sha)

    def test_covered_missing_ancestor_cascade_ejection_cleared_while_unrelated_preserved(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-cascade-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            staging_branch = "release-staging/cascade-test"
            _git(repo, "branch", staging_branch, main_sha)
            run_git = _make_run_git(repo)
            items = [_verified_item(c1, 3945), _verified_item(c2, 4153)]
            outside_sha = "f" * 40
            unrelated_outside = {
                "number": 9999,
                "commit": outside_sha,
                "reason": "cherry_pick_blocked_by_missing_ancestor",
                "transient": True,
            }
            non_cascade_covered = {
                "number": 4153,
                "commit": c2,
                "reason": "merge_back_conflict_with_release_branch",
            }
            replay_ejections = [
                {"number": 3945, "commit": c1, "reason": "cherry_pick_conflict_after_main_hotfix"},
                {
                    "number": 4153,
                    "commit": c2,
                    "reason": "cherry_pick_blocked_by_missing_ancestor",
                    "transient": True,
                },
                unrelated_outside,
                non_cascade_covered,
            ]
            batch_state: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "50"}):
                new_head, replayed, remaining_ej = maybe_apply_cumulative_verified_range_convergence(
                    staging_branch, main_sha, [c1, c2], set(), main_sha, [], list(replay_ejections),
                    run_git=run_git,
                    prepared_before_truncation=items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state=batch_state,
                    main_ref=resolve_live_main_ref(run_git),
                )
            self.assertNotEqual(new_head, main_sha)
            self.assertEqual([r["pr_number"] for r in replayed], [3945, 4153])
            self.assertTrue(all(r["replayed_sha"] == new_head for r in replayed))
            self.assertEqual(remaining_ej, [unrelated_outside, non_cascade_covered])
            self.assertTrue(batch_state.get("cumulative_verified_range_converged"))

    def test_checkout_failure_rolls_back_to_prior_linear_replayed_head_not_main(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-linear-rb-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _git(repo, "checkout", "-b", "release/2026-12-23", base_sha)
            c1 = _commit_file(repo, "clean.txt", "clean-feature\n", "feat: clean c1 (#3940)")
            c2 = _commit_file(repo, "shared.txt", "line1-rel-v1\nline2\nline3\nline4-from-c2\n", "feat: c2 (#3945)")
            c3 = _commit_file(
                repo,
                "shared.txt",
                "line1-main-hotfix\nline2\nline3\nline4-reconciled\n",
                "fix: reconcile c2 (#4153)",
            )
            _git(repo, "checkout", "main")
            main_sha = _commit_file(repo, "shared.txt", "line1-main-hotfix\nline2\nline3\n", "hotfix: main line1")

            real_run_git = _make_run_git(repo)
            items = [_verified_item(c1, 3940), _verified_item(c2, 3945), _verified_item(c3, 4153)]
            staging_branch = "release-staging/linear-rb-test"
            c1_prime, lin_replayed, lin_ejected = initialize_staging_branch(
                staging_branch, main_sha, items, real_run_git,
            )
            self.assertNotEqual(c1_prime, main_sha)
            self.assertEqual([r["pr_number"] for r in lin_replayed], [3940])
            self.assertEqual(lin_replayed[0]["replayed_sha"], c1_prime)
            self.assertEqual(_git(repo, "rev-parse", staging_branch), c1_prime)
            self.assertTrue(any(ej.get("reason") == "cherry_pick_conflict_after_main_hotfix" for ej in lin_ejected))

            checkout_count = 0

            def failing_checkout_run_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                nonlocal checkout_count
                if args and args[0] == "checkout":
                    checkout_count += 1
                    if checkout_count == 1:
                        real_run_git(args)
                        return subprocess.CompletedProcess(list(args), 1, "", "simulated checkout failure")
                return real_run_git(args)

            batch_state: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "50"}):
                base_after, replayed_after, ej_after = maybe_apply_cumulative_verified_range_convergence(
                    staging_branch, main_sha, [c1, c2, c3], set(), c1_prime, list(lin_replayed), list(lin_ejected),
                    run_git=failing_checkout_run_git,
                    prepared_before_truncation=items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state=batch_state,
                    main_ref=resolve_live_main_ref(real_run_git),
                )
            self.assertEqual(checkout_count, 2)
            self.assertEqual(base_after, c1_prime)
            self.assertEqual(replayed_after, lin_replayed)
            self.assertEqual(ej_after, lin_ejected)
            self.assertEqual(_git(repo, "rev-parse", staging_branch), c1_prime)
            self.assertNotEqual(_git(repo, "rev-parse", staging_branch), main_sha)
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), c1_prime)
            self.assertNotIn("cumulative_verified_range_converged", batch_state)

    def test_tail_audited_issue_bundle_unverified_excluded_and_beyond_cap_trimmed_fail_closed(self) -> None:
        repo_name = "oahcom/aimba-release-train"
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-tail-bundle-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            _git(repo, "checkout", "release/2026-12-23")
            c3 = _commit_file(repo, "bundle_a.txt", "part1\n", "feat: issue 777 part 1 (#5001)")
            c4 = _commit_file(repo, "bundle_b.txt", "part2\n", "feat: issue 777 part 2 (#5002)")
            c5 = _commit_file(repo, "bundle_c.txt", "part3\n", "feat: issue 888 part 2 (#5003)")
            _git(repo, "checkout", "main")

            run_git = _make_run_git(repo)
            base_items = [
                _verified_item(c1, 3945, closing_issues=(), repo_name=repo_name),
                _verified_item(c2, 4153, closing_issues=(), repo_name=repo_name),
            ]
            # Ensure closingIssuesReferences is present on base items (empty list).
            for it in base_items:
                it["pr_meta"]["closingIssuesReferences"] = []
            c3_item = _verified_item(c3, 5001, closing_issues=(777,), repo_name=repo_name)
            c4_unverified = _verified_item(c4, 5002, closing_issues=(777,), repo_name=repo_name)
            initial_ej = [{"number": 3945, "commit": c1, "reason": "cherry_pick_conflict_after_main_hotfix"}]

            # Case 1: Tail has c3 (verified, closes #777) and c4 (unverified, closes #777).
            # c3 must be trimmed fail-closed; only [c1, c2] converge.
            staging_1 = "release-staging/tail-bundle-unverified"
            _git(repo, "branch", staging_1, main_sha)
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "10"}):
                head_1, replayed_1, ej_1 = maybe_apply_cumulative_verified_range_convergence(
                    staging_1, main_sha, [c1, c2, c3, c4], set(), main_sha, [], list(initial_ej),
                    run_git=run_git,
                    prepared_before_truncation=base_items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state={},
                    run_audit_fn=lambda shas: ([c3_item], [c4_unverified]),
                    main_ref=resolve_live_main_ref(run_git),
                    repo_name=repo_name,
                )
            self.assertNotEqual(head_1, main_sha)
            self.assertEqual([r["pr_number"] for r in replayed_1], [3945, 4153])
            self.assertEqual(ej_1, [])

            # Case 2: Both c3 and c4 are returned as verified, but c4 has hard label do-not-merge.
            # Unified atomic units bind {c3, c4} -> unit:issue:777 so c3 is trimmed fail-closed.
            c4_hard_blocked = _verified_item(
                c4, 5002, labels=("do-not-merge",), closing_issues=(777,), repo_name=repo_name,
            )
            staging_2 = "release-staging/tail-bundle-hard-label"
            _git(repo, "branch", staging_2, main_sha)
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "10"}):
                head_2, replayed_2, ej_2 = maybe_apply_cumulative_verified_range_convergence(
                    staging_2, main_sha, [c1, c2, c3, c4], set(), main_sha, [], list(initial_ej),
                    run_git=run_git,
                    prepared_before_truncation=base_items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state={},
                    run_audit_fn=lambda shas: ([c3_item, c4_hard_blocked], []),
                    main_ref=resolve_live_main_ref(run_git),
                    repo_name=repo_name,
                )
            self.assertNotEqual(head_2, main_sha)
            self.assertEqual([r["pr_number"] for r in replayed_2], [3945, 4153])
            self.assertEqual(ej_2, [])

            # Case 3: c3 (in tail, closes #888) has sibling c5 past max_commits=3.
            # c3 must be trimmed fail-closed; only [c1, c2] converge.
            c3_888 = _verified_item(c3, 5001, closing_issues=(888,), repo_name=repo_name)
            c5_meta = _verified_item(c5, 5003, closing_issues=(888,), repo_name=repo_name)["pr_meta"]
            staging_3 = "release-staging/tail-bundle-beyond-cap"
            _git(repo, "branch", staging_3, main_sha)
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "3"}):
                head_3, replayed_3, ej_3 = maybe_apply_cumulative_verified_range_convergence(
                    staging_3, main_sha, [c1, c2, c3, c5], set(), main_sha, [], list(initial_ej),
                    run_git=run_git,
                    prepared_before_truncation=base_items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state={},
                    run_audit_fn=lambda shas: ([c3_888], []),
                    main_ref=resolve_live_main_ref(run_git),
                    repo_name=repo_name,
                    resolve_pr_num=lambda sha: 5003 if sha == c5 else None,
                    get_pr_meta=lambda pr: c5_meta if pr == 5003 else None,
                )
            self.assertNotEqual(head_3, main_sha)
            self.assertEqual([r["pr_number"] for r in replayed_3], [3945, 4153])
            self.assertEqual(ej_3, [])

    def test_invalid_rollback_sha_aborts_before_mutating_staging_and_failed_rollback_raises(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-rb-guard-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            staging_branch = "release-staging/rb-guard-test"
            _git(repo, "checkout", "-B", staging_branch, main_sha)
            real_run_git = _make_run_git(repo)
            items = [_verified_item(c1, 3945), _verified_item(c2, 4153)]

            # (a) Unresolvable rollback_sha aborts cleanly BEFORE any checkout -B.
            checkout_calls: List[Sequence[str]] = []

            def tracking_run_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                if args and args[0] == "checkout":
                    checkout_calls.append(args)
                return real_run_git(args)

            res_invalid = try_cumulative_verified_range_merge(
                staging_branch,
                main_sha,
                items,
                tracking_run_git,
                expected_main_sha=main_sha,
                rollback_sha="0" * 40,
            )
            self.assertIsNone(res_invalid)
            self.assertEqual(checkout_calls, [])
            self.assertEqual(_git(repo, "rev-parse", staging_branch), main_sha)

            # (b) Failed rollback raises RuntimeError fail-closed instead of swallowing.
            def both_checkouts_fail_run_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                if args and args[0] == "checkout":
                    return subprocess.CompletedProcess(list(args), 1, "", "simulated checkout failure")
                return real_run_git(args)

            with self.assertRaises(RuntimeError):
                try_cumulative_verified_range_merge(
                    staging_branch,
                    main_sha,
                    items,
                    both_checkouts_fail_run_git,
                    expected_main_sha=main_sha,
                    rollback_sha=main_sha,
                )

    def test_covered_atomic_rollback_cascade_ejections_cleared_while_outside_and_non_cascade_preserved(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-cumconv-atomic-cascade-") as tmp:
            repo, main_sha, c1, c2 = self._build_reconciled_conflict_repo(Path(tmp))
            staging_branch = "release-staging/atomic-cascade-test"
            _git(repo, "branch", staging_branch, main_sha)
            run_git = _make_run_git(repo)
            items = [_verified_item(c1, 3945), _verified_item(c2, 4153)]
            outside_sha = "e" * 40
            outside_cascade = {
                "number": 9001,
                "commit": outside_sha,
                "reason": "atomic_unit_sibling_failed_rollback:unit:issue:999",
            }
            non_cascade_covered = {
                "number": 4153,
                "commit": c2,
                "reason": "merge_back_conflict_with_release_branch",
            }
            replay_ejections = [
                {"number": 3945, "commit": c1, "reason": "cherry_pick_conflict_after_main_hotfix"},
                {"number": 4153, "commit": c2, "reason": "attested_pair_ejected_atomic_rollback:#3945"},
                {"number": 4153, "commit": c2, "reason": "attested_pair_a_ejected_atomic_rollback:#3945"},
                {"number": 4153, "commit": c2, "reason": "atomic_unit_sibling_failed_rollback:unit:issue:600"},
                outside_cascade,
                non_cascade_covered,
            ]
            batch_state: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {CUMULATIVE_CONVERGENCE_ENV_VAR: "50"}):
                new_head, replayed, remaining_ej = maybe_apply_cumulative_verified_range_convergence(
                    staging_branch, main_sha, [c1, c2], set(), main_sha, [], list(replay_ejections),
                    run_git=run_git,
                    prepared_before_truncation=items,
                    remaining_isolated=[],
                    remaining_unverified=[],
                    batch_state=batch_state,
                    main_ref=resolve_live_main_ref(run_git),
                )
            self.assertNotEqual(new_head, main_sha)
            self.assertEqual([r["pr_number"] for r in replayed], [3945, 4153])
            self.assertEqual(remaining_ej, [outside_cascade, non_cascade_covered])
            self.assertTrue(batch_state.get("cumulative_verified_range_converged"))


if __name__ == "__main__":
    unittest.main()
