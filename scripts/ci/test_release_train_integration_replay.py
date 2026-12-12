"""Unit tests for daytime release integration branch helpers (#2802)."""
from __future__ import annotations

import unittest
from unittest import mock
from datetime import datetime, timezone
import io
import json
import subprocess
import tempfile
from pathlib import Path

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import (
    audit_integrated_commits,
    build_integration_protection_payload,
    diagnose_nonstandard_pr_bases,
    diagnose_superseded_integrations,
    extract_pr_numbers_from_commits,
    fetch_release_branch,
    initialize_staging_branch,
    replay_verified_commits,
    retarget_open_prs,
    should_keep_release_branch_locked,
    sync_release_branch_to_main,
)


class LocalGitReplayTests(unittest.TestCase):
    def _git(self, cwd: Path, *args: str) -> subprocess.CompletedProcess:
        command = ["git"]
        if args and args[0] in {"cherry-pick", "commit"}:
            command.extend([
                "-c", "user.name=aimba-release-train",
                "-c", "user.email=release-train@aimba.local",
            ])
        return subprocess.run([*command, *args], cwd=cwd, text=True, capture_output=True)

    def _ok(self, cwd: Path, *args: str) -> str:
        proc = self._git(cwd, *args)
        if proc.returncode:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
        return proc.stdout.strip()

    def _repository(self, root: Path, *, conflict: bool):
        work = root / "work"
        bare = root / "origin.git"
        work.mkdir()
        self._ok(root, "init", "--bare", str(bare))
        self._ok(work, "init", "-b", "main")
        self._ok(work, "config", "user.name", "Test")
        self._ok(work, "config", "user.email", "test@example.invalid")
        (work / "shared.txt").write_text("base\n")
        (work / "conflict.txt").write_text("base\n")
        self._ok(work, "add", ".")
        self._ok(work, "commit", "-m", "base")
        base = self._ok(work, "rev-parse", "HEAD")
        self._ok(work, "remote", "add", "origin", str(bare))
        self._ok(work, "push", "-u", "origin", "main")
        self._ok(work, "checkout", "-b", "release/2026-12-05")
        (work / "conflict.txt").write_text("release version\n" if conflict else "base\n")
        if conflict:
            self._ok(work, "add", "conflict.txt")
            self._ok(work, "commit", "-m", "release conflicting change (#101)")
            conflict_sha = self._ok(work, "rev-parse", "HEAD")
        else:
            conflict_sha = None
        (work / "clean.txt").write_text("release payload\n")
        self._ok(work, "add", "clean.txt")
        self._ok(work, "commit", "-m", "release clean change (#102)")
        clean_sha = self._ok(work, "rev-parse", "HEAD")
        self._ok(work, "push", "origin", "release/2026-12-05")
        self._ok(work, "checkout", "main")
        (work / "hotfix.txt").write_text("emergency hotfix\n")
        if conflict:
            (work / "conflict.txt").write_text("main hotfix version\n")
        self._ok(work, "add", ".")
        self._ok(work, "commit", "-m", "main emergency hotfix")
        main_sha = self._ok(work, "rev-parse", "HEAD")
        self._ok(work, "push", "origin", "main")
        clone = root / "clone"
        self._ok(root, "clone", "--no-tags", "--single-branch", "--branch", "main", str(bare), str(clone))
        return work, bare, clone, base, main_sha, conflict_sha, clean_sha

    def test_single_branch_clone_fetches_explicit_release_refspec(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-fetch-test-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, _main, _conflict, _clean = self._repository(root, conflict=False)
            sha = fetch_release_branch(
                lambda refspec: self._ok(clone, "fetch", "origin", refspec),
                lambda ref: self._ok(clone, "rev-parse", "--verify", ref),
                "release/2026-12-05",
            )
            self.assertEqual(sha, self._ok(clone, "rev-parse", "refs/remotes/origin/release/2026-12-05"))
            self.assertEqual(self._ok(clone, "rev-parse", "--is-shallow-repository"), "false")

    def test_release_branch_already_ancestor_of_main_has_no_preintegrated_commits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-already-promoted-") as tmp:
            root = Path(tmp)
            work = root / "work"
            bare = root / "origin.git"
            work.mkdir()
            self._ok(root, "init", "--bare", str(bare))
            self._ok(work, "init", "-b", "main")
            self._ok(work, "config", "user.name", "Test")
            self._ok(work, "config", "user.email", "test@example.invalid")
            (work / "base.txt").write_text("base\n")
            self._ok(work, "add", ".")
            self._ok(work, "commit", "-m", "base")
            self._ok(work, "remote", "add", "origin", str(bare))
            self._ok(work, "push", "-u", "origin", "main")
            self._ok(work, "branch", "release/2026-12-05")
            self._ok(work, "push", "origin", "release/2026-12-05")
            (work / "main-only.txt").write_text("main advancement\n")
            self._ok(work, "add", ".")
            self._ok(work, "commit", "-m", "main advanced after release branch creation")
            main_sha = self._ok(work, "rev-parse", "HEAD")
            self._ok(work, "push", "origin", "main")
            clone = root / "clone"
            self._ok(root, "clone", "--no-tags", "--single-branch", "--branch", "main", str(bare), str(clone))
            self._ok(clone, "fetch", "origin", "refs/heads/release/2026-12-05:refs/remotes/origin/release/2026-12-05")
            release_sha = self._ok(clone, "rev-parse", "--verify", "refs/remotes/origin/release/2026-12-05")
            commits = self._ok(clone, "rev-list", "--reverse", f"{main_sha}..refs/remotes/origin/release/2026-12-05")
            self.assertEqual(commits, "")
            self.assertEqual(self._ok(clone, "merge-base", "--is-ancestor", release_sha, main_sha), "")

            staging_sha, replayed, ejected = initialize_staging_branch(
                "release-staging/2026-12-05", main_sha, [],
                lambda args: self._git(clone, *args),
            )
            self.assertEqual(staging_sha, main_sha)
            self.assertEqual(replayed, [])
            self.assertEqual(ejected, [])
            self.assertEqual(self._ok(clone, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(self._ok(clone, "log", "-1", "--format=%s"), "main advanced after release branch creation")
            self.assertEqual((clone / "main-only.txt").read_text(), "main advancement\n")

    def test_integration_ancestry_git_error_fails_closed_without_replay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-ancestry-error-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, main_sha, _conflict, _clean = self._repository(root, conflict=False)
            self._ok(
                clone, "fetch", "origin",
                "refs/heads/release/2026-12-05:refs/remotes/origin/release/2026-12-05",
            )
            integration_ref = "refs/remotes/origin/release/2026-12-05"
            calls = []

            def failing_ancestry(args):
                calls.append(list(args))
                if args[:3] == ["merge-base", "--is-ancestor", main_sha]:
                    return subprocess.CompletedProcess(args, 128, "", "fatal: bad object injected")
                return self._git(clone, *args)

            with self.assertRaisesRegex(RuntimeError, r"returncode=128.*fatal: bad object injected"):
                initialize_staging_branch(
                    "release-staging/2026-12-05", main_sha, [], failing_ancestry,
                    integration_ref=integration_ref,
                )

            self.assertEqual(calls, [["merge-base", "--is-ancestor", main_sha, integration_ref]])
            self.assertFalse(any(args and args[0] == "checkout" for args in calls))
            self.assertFalse(any("cherry-pick" in args for args in calls))

    def test_main_hotfix_and_release_commit_replay_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-replay-clean-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, main_sha, _conflict, clean_sha = self._repository(root, conflict=False)
            self._ok(clone, "checkout", "-b", "release-staging/2026-12-05", main_sha)
            verified = [{"commit": {"sha": clean_sha}, "pr_number": 102}]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: self._git(clone, *args),
            )
            self.assertEqual([item["pr_number"] for item in replayed], [102])
            self.assertEqual(ejected, [])
            self.assertEqual((clone / "hotfix.txt").read_text(), "emergency hotfix\n")
            self.assertEqual((clone / "clean.txt").read_text(), "release payload\n")
            self.assertEqual(self._ok(clone, "merge-base", "--is-ancestor", main_sha, "HEAD"), "")

    def test_cherry_pick_conflict_aborts_and_later_verified_commit_survives(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-replay-conflict-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, main_sha, conflict_sha, clean_sha = self._repository(root, conflict=True)
            self._ok(clone, "checkout", "-b", "release-staging/2026-12-05", main_sha)
            verified = [
                {"commit": {"sha": conflict_sha}, "pr_number": 101},
                {"commit": {"sha": clean_sha}, "pr_number": 102},
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: self._git(clone, *args),
            )
            self.assertEqual([item["pr_number"] for item in replayed], [102])
            self.assertEqual(ejected, [{
                "number": 101,
                "commit": conflict_sha,
                "reason": "cherry_pick_conflict_after_main_hotfix",
            }])
            self.assertEqual((clone / "conflict.txt").read_text(), "main hotfix version\n")
            self.assertEqual((clone / "hotfix.txt").read_text(), "emergency hotfix\n")
            self.assertEqual((clone / "clean.txt").read_text(), "release payload\n")
            self.assertEqual(self._ok(clone, "status", "--porcelain"), "")

    def test_merge_tree_precheck_skips_commit_that_would_conflict_on_release_merge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-merge-tree-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release has C1 (v0->v1), C2 (v1->v2 on same line, not in batch), C3 (unrelated clean.txt)
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #201")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #202")
            (repo / "clean.txt").write_text("clean\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #203")
            c3 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = self._ok(repo, "rev-parse", "HEAD")

            # Cherry-picking C1 alone onto main would conflict when release merges main (v0->v1 vs v0->v2)
            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            verified = [
                {"commit": {"sha": c1}, "pr_number": 201},
                {"commit": {"sha": c3}, "pr_number": 203},
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: self._git(repo, *args), convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed], [203])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 201)
            self.assertIn("merge_back_conflict_with_release_branch", ejected[0]["reason"])
            self.assertIn("shared.txt", ejected[0]["reason"])
            # Resulting staging HEAD merges cleanly back into release
            staging_head = self._ok(repo, "rev-parse", "HEAD")
            mt = self._git(repo, "merge-tree", "--write-tree", release_sha, staging_head)
            self.assertEqual(mt.returncode, 0)

    def test_top_up_replayed_slots_counts_only_successful_cherry_picks(self) -> None:
        from scripts.ci.release_train_selection_replay import _top_up_replayed_slots

        with tempfile.TemporaryDirectory(prefix="release-top-up-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "dep.txt").write_text("dep0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #300")
            c0 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #301")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "dep.txt").write_text("dep1\n")
            self._ok(repo, "commit", "-am", "PR #302")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #303")
            c3 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "ok1.txt").write_text("1\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #304")
            c4 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "ok2.txt").write_text("2\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #305")
            c5 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c5

            # Initial slice of size 2 = [c1, c2]: c1 fails merge-tree, c2 fails cherry-pick -> 0 replayed
            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            run_git = lambda args: self._git(repo, *args)
            by_sha = {c0: 300, c1: 301, c2: 302, c3: 303, c4: 304, c5: 305}
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c1}, "pr_number": 301}, {"commit": {"sha": c2}, "pr_number": 302}],
                run_git,
                convergence_ref=release_sha,
            )
            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 2)

            batch_state = {"partial_batch": True, "selected_commits": 2}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c1, c2, c4, c5], set(), 2, replayed, ejected,
                effective_max=2, convergence_ref=release_sha,
                run_audit_fn=lambda shas: ([{"commit": {"sha": s}, "pr_number": by_sha[s]} for s in shas], []),
                run_git=run_git, batch_state=batch_state,
            )
            self.assertIsNotNone(new_head)
            self.assertEqual([item["pr_number"] for item in replayed], [304, 305])
            self.assertEqual(batch_state["selected_commits"], 2)
            self.assertTrue(batch_state["partial_batch"])
            self.assertTrue(batch_state["has_isolated_commits"])
            # Resulting HEAD merges cleanly back into release
            mt = self._git(repo, "merge-tree", "--write-tree", release_sha, new_head)
            self.assertEqual(mt.returncode, 0)

    def test_batch_merge_tree_allows_original_plus_fix_commit_together(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-batch-fix-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # C1 changes v0->v1, C2 (fix) changes v1->v2 on the same line
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #401")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #402 fix")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c2

            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c1}, "pr_number": 401}, {"commit": {"sha": c2}, "pr_number": 402}],
                lambda args: self._git(repo, *args),
                convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed], [401, 402])
            self.assertEqual(ejected, [])
            self.assertEqual((repo / "shared.txt").read_text(), "v2\n")

    def test_audit_skips_ejected_label_until_label_is_removed(self) -> None:
        sha = "a" * 40
        labels = [{"name": "release-ejected"}]
        meta = {
            "number": 501,
            "state": "MERGED",
            "mergedAt": "2026-12-11T00:00:00Z",
            "baseRefName": "release/2026-12-11",
            "mergeCommit": {"oid": sha},
            "labels": labels,
        }
        verify_calls = []
        verified, unverified = audit_integrated_commits(
            [{"sha": sha, "subject": "feat: bad (#501)"}],
            lambda _n: meta,
            lambda m: (verify_calls.append(m["number"]), (True, "ok"))[1],
            integration_branch="release/2026-12-11",
        )
        self.assertEqual(verified, [])
        self.assertEqual(unverified, [])
        self.assertEqual(verify_calls, [])

        # Once the label is removed, the train audits it again normally
        labels.clear()
        verified2, unverified2 = audit_integrated_commits(
            [{"sha": sha, "subject": "feat: bad (#501)"}],
            lambda _n: meta,
            lambda m: (verify_calls.append(m["number"]), (True, "ok"))[1],
            integration_branch="release/2026-12-11",
        )
        self.assertEqual(len(verified2), 1)
        self.assertEqual(unverified2, [])
        self.assertEqual(verify_calls, [501])

    def test_conflict_file_filtering_keeps_original_plus_fix_and_marks_transient(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-conflict-filter-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            (repo / "other.txt").write_text("o0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release has: A (other.txt o0->o1), C1 (shared.txt v0->v1), C2 (shared.txt v1->v2), A2 (other.txt o1->o2, not in batch)
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "other.txt").write_text("o1\n")
            self._ok(repo, "commit", "-am", "PR #601")
            a1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #602")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #603 fix")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "other.txt").write_text("o2\n")
            self._ok(repo, "commit", "-am", "PR #604")
            release_sha = self._ok(repo, "rev-parse", "HEAD")

            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            replayed, ejected = replay_verified_commits(
                [
                    {"commit": {"sha": a1}, "pr_number": 601},
                    {"commit": {"sha": c1}, "pr_number": 602},
                    {"commit": {"sha": c2}, "pr_number": 603},
                ],
                lambda args: self._git(repo, *args),
                convergence_ref=release_sha,
            )
            # Only A (#601) touched conflicted other.txt; C1+C2 (#602, #603) stay together!
            self.assertEqual([item["pr_number"] for item in replayed], [602, 603])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 601)
            self.assertTrue(ejected[0].get("transient"))

            # eject_replay_failures must NOT permanently stamp release-ejected on transient deferrals
            from scripts.ci.release_train_integration import eject_replay_failures
            called = []
            class _StubGH:
                def eject_pr(self, pr_num: int, reason: str, *, is_integrated: bool = False) -> None:
                    called.append((pr_num, reason, is_integrated))
            eject_replay_failures(_StubGH(), ejected, "release/2026-12-11")
            self.assertEqual(called, [])

    def test_top_up_replayed_slots_fails_closed_on_unverified_when_isolation_disabled(self) -> None:
        from scripts.ci.release_train_selection_replay import _top_up_replayed_slots
        from scripts.ci import release_train_selection_replay as rtsr

        with self.assertRaises(rtsr.IntegrationAuditBlockedError):
            _top_up_replayed_slots(
                None, "/tmp", ["a" * 40, "b" * 40], set(), 1, [], [],
                effective_max=2, convergence_ref="HEAD",
                run_audit_fn=lambda shas: ([], [{"pr_number": 701, "reason": "missing evidence"}]),
                run_git=lambda _a: None, batch_state={}, isolate_unverified=False,
            )

    def test_replay_records_replayed_sha_for_phase1c_zero_double_replay(self) -> None:
        from scripts.ci.release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head

        with tempfile.TemporaryDirectory(prefix="release-zero-double-replay-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "base.txt").write_text("base\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            base_sha = self._ok(repo, "rev-parse", "HEAD")

            # Diverge main with an unrelated hotfix
            (repo / "hotfix.txt").write_text("hotfix\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "hotfix on main")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release/today branches from base_sha with two commits
            self._ok(repo, "checkout", "-b", "release/2026-12-11", base_sha)
            (repo / "a.txt").write_text("a\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #801")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "b.txt").write_text("b\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #802")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c2

            # Phase 0 replays c1, c2 onto main_sha
            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c1}, "pr_number": 801}, {"commit": {"sha": c2}, "pr_number": 802}],
                lambda args: self._git(repo, *args),
                convergence_ref=release_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 2)
            r1 = replayed[0]["replayed_sha"]
            r2 = replayed[1]["replayed_sha"]
            phase0_head = self._ok(repo, "rev-parse", "HEAD")
            self.assertEqual(r2, phase0_head)
            self.assertNotEqual(r1, c1)
            self.assertNotEqual(r2, c2)

            # Phase 1C receives replayed SHAs and fast-forwards directly to exact phase0_head (no second cherry-pick!)
            cands = [
                PromotionCandidate(sha=r1, pr_number=801, head_sha=c1, is_open_pr=False),
                PromotionCandidate(sha=r2, pr_number=802, head_sha=c2, is_open_pr=False),
            ]
            seen_ci_shas = []
            promo_sha, accepted, promo_ejected = isolate_and_build_promotion_head(
                cands,
                base_sha=main_sha,
                staging_branch="release-staging/split-test",
                repo_dir=str(repo),
                verify_candidate_ci=lambda sha, _s: (seen_ci_shas.append(sha), (True, []))[1],
                convergence_ref=release_sha,
            )
            self.assertEqual(promo_ejected, [])
            self.assertEqual([c.pr_number for c in accepted], [801, 802])
            self.assertEqual(promo_sha, phase0_head)
            self.assertEqual(seen_ci_shas, [phase0_head])

    def test_owner_reject_isolation_blocks_on_merge_tree_conflict_with_release(self) -> None:
        from scripts.ci.release_train_owner_rejection import ReplayConflictError, isolate_and_replay_remaining_prs
        from scripts.ci.release_train_promotion_split import PromotionCandidate, _resolve_candidate_commit_shas

        with tempfile.TemporaryDirectory(prefix="release-owner-reject-mt-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release has C1 (v0->v1) and C2 (v1->v2 on same line)
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #901")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #902")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c2

            # If Owner rejects PR #902 and tries to replay PR #901 alone, main(v1) vs release(v2) conflicts on merge-back
            cands = [
                PromotionCandidate(sha=c1, pr_number=901, head_sha=c1, is_open_pr=False),
                PromotionCandidate(sha=c2, pr_number=902, head_sha=c2, is_open_pr=False),
            ]
            with self.assertRaises(ReplayConflictError) as ctx:
                isolate_and_replay_remaining_prs(
                    cands,
                    rejected_prs=[902],
                    base_sha=main_sha,
                    staging_branch="release-staging/owner-mt",
                    repo_dir=str(repo),
                    resolve_candidate_commits=_resolve_candidate_commit_shas,
                    convergence_ref=release_sha,
                )
            self.assertIn("shared.txt", str(ctx.exception))
            self.assertTrue(
                any("merge_back_conflict_with_release_branch" in str(it.get("reason", "")) for it in ctx.exception.conflict_chain)
            )



if __name__ == "__main__":
    unittest.main()
