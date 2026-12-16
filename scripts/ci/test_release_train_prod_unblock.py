"""Regression tests for production-unblocking fixes:
1. Open-PR 1:N commits + diverged release/* + base-sync merges -> 1 atomic linear squash commit.
2. PR #94 verdict parser false positives (#3187 negated rejection, #3209 domain state name).
3. Issue #63 Item 2 isolation slot budget (head-of-line unverified commits never starve max_commits).
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_train_evidence as rte
import release_train_git_utils as rtgu
import pr_owner_gate as rtog
import release_train_selection_replay as rtsr
from release_train_github import CandidatePR


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_diverged_repo(tmp: Path) -> Tuple[Path, Path, str, str]:
    """Create bare origin + work clone where main and release/2026-12-11 diverge on a shared file."""
    bare = tmp / "origin.git"
    work = tmp / "work"
    bare.mkdir()
    _git(bare, "init", "--bare", "-b", "main")
    _git(tmp, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "tester")
    _git(work, "config", "user.email", "tester@example.com")

    (work / "shared.md").write_text("base-line\n", encoding="utf-8")
    (work / "app.txt").write_text("v0\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "init")
    _git(work, "push", "origin", "main")

    # Diverged release/2026-12-11 modifies shared.md one way
    _git(work, "checkout", "-b", "release/2026-12-11")
    (work / "shared.md").write_text("release-side-change\n", encoding="utf-8")
    (work / "unpromoted.txt").write_text("must-not-smuggle\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: unpromoted release work (#900)")
    rel_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", "release/2026-12-11")

    # main modifies shared.md a DIFFERENT way (guarantees `git merge release/2026-12-11` conflicts!)
    _git(work, "checkout", "main")
    (work / "shared.md").write_text("main-side-change\n", encoding="utf-8")
    _git(work, "add", "shared.md")
    _git(work, "commit", "-m", "feat: main cherry-pick (#800)")
    main_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", "main")
    _git(work, "fetch", "origin")
    return bare, work, main_sha, rel_sha


class _FakeGH:
    def __init__(self) -> None:
        self.ejected: List[Tuple[int, str]] = []

    def _git_remote(self, args: Sequence[str], *, cwd: str) -> str:
        return _git(Path(cwd), *args)

    def _run(self, args: Sequence[str], *, cwd: str) -> str:
        proc = subprocess.run(args, cwd=cwd, text=True, capture_output=True, check=True)
        return proc.stdout

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected.append((pr_number, reason))

    def get_check_runs(self, sha: str) -> Dict[str, Any]:
        return {}


class TestOpenPRAtomicSquashReplay(unittest.TestCase):
    def test_diverged_release_multi_commit_and_base_sync_merge_apply_cleanly_without_false_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bare, work, main_sha, rel_sha = _init_diverged_repo(Path(td))
            today = "release/2026-12-11"

            # Advance release/2026-12-11 with a second unpromoted commit
            _git(work, "checkout", today)
            (work / "rel2.txt").write_text("rel2\n", encoding="utf-8")
            _git(work, "add", "rel2.txt")
            _git(work, "commit", "-m", "feat: second unpromoted (#901)")
            rel_sha2 = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", today)
            _git(work, "fetch", "origin")

            # Open PR #3347: branches from rel_sha, 2 commits + GitHub "Update branch" sync merge from rel_sha2 + 1 commit
            _git(work, "checkout", "-b", "pr-3347-src", rel_sha)
            (work / "pr3347_a.txt").write_text("part1\n", encoding="utf-8")
            _git(work, "add", "pr3347_a.txt")
            _git(work, "commit", "-m", "wip: part 1")
            (work / "pr3347_b.txt").write_text("part2\n", encoding="utf-8")
            _git(work, "add", "pr3347_b.txt")
            _git(work, "commit", "-m", "wip: part 2")
            _git(work, "merge", "--no-ff", "-m", f"Merge branch '{today}' into pr-3347-src", rel_sha2)
            (work / "pr3347_b.txt").write_text("part2-final\n", encoding="utf-8")
            _git(work, "add", "pr3347_b.txt")
            _git(work, "commit", "-m", "docs: final polish")
            pr_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", f"HEAD:refs/pull/3347/head")

            # Verify resolve_open_pr_replay_commits collapses to 1 atomic linear squash commit
            commits, err = rtgu.resolve_open_pr_replay_commits(
                str(work), pr_head, main_sha,
                pr_number=3347, subject="docs(storage): contract", today_branch=today, squash_clean_base=False,
            )
            self.assertIsNone(err)
            self.assertEqual(len(commits), 1)
            parents = _git(work, "rev-list", "--parents", "-n", "1", commits[0]).split()
            self.assertEqual(len(parents), 2)  # strictly 1 parent (linear)

            # Verify run_staging_integration_batches applies PR #3347 cleanly onto main with ZERO ancestor conflict
            _git(work, "checkout", "-B", "release-staging/test", main_sha)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            pr_obj = CandidatePR(
                number=3347, title="docs(storage): contract", head_sha=pr_head,
                created_at="2026-12-11T00:00:00Z", is_draft=False,
                labels=[], checks={}, comments=[], base_branch=today,
            )
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), [pr_obj], today,
                main_sha, [], timeout_per_pr=30,
                batch_size=4, ejected=ejected,
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                bisect_batch_fn=lambda items, probe: (items, []) if probe(items)[0] else ([], [(items[0], ["fail"])]),
            )
            self.assertEqual(ejected, [])
            self.assertEqual([p.number for p in surviving], [3347])
            self.assertNotEqual(last_sha, main_sha)
            # Linear history preserved: exactly 1 commit on top of main_sha
            count = int(_git(work, "rev-list", "--count", f"{main_sha}..{last_sha}"))
            self.assertEqual(count, 1)
            self.assertEqual(_git(work, "rev-list", "--merges", f"{main_sha}..{last_sha}"), "")
            # shared.md kept main's content, unpromoted files NOT smuggled, PR files present
            self.assertEqual(_git(work, "show", f"{last_sha}:shared.md"), "main-side-change")
            files = set(_git(work, "ls-tree", "-r", "--name-only", last_sha).splitlines())
            self.assertIn("pr3347_a.txt", files)
            self.assertIn("pr3347_b.txt", files)
            self.assertNotIn("unpromoted.txt", files)
            self.assertNotIn("rel2.txt", files)

    def test_fail_closed_side_branch_merge_diverged_merge_base_and_real_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, work, main_sha, rel_sha = _init_diverged_repo(Path(td))
            today = "release/2026-12-11"

            # 1) Non-base side-branch merge MUST fail closed
            _git(work, "checkout", "-b", "side-x", rel_sha)
            (work / "side.txt").write_text("side\n", encoding="utf-8")
            _git(work, "add", "side.txt")
            _git(work, "commit", "-m", "side work")
            side_sha = _git(work, "rev-parse", "HEAD")

            _git(work, "checkout", "-b", "pr-side-merge", rel_sha)
            (work / "a.txt").write_text("a\n", encoding="utf-8")
            _git(work, "add", "a.txt")
            _git(work, "commit", "-m", "pr work")
            _git(work, "merge", "--no-ff", "-m", "merge side", side_sha)
            bad_side_head = _git(work, "rev-parse", "HEAD")

            commits, err = rtgu.resolve_open_pr_replay_commits(
                str(work), bad_side_head, main_sha, pr_number=4001, today_branch=today, squash_clean_base=False,
            )
            self.assertEqual(commits, [])
            self.assertIsNotNone(err)
            self.assertIn("merge_commit_requires_linear_history", err or "")

            # 2) Incomparable merge-bases (PR merges main into diverged release/* branch) MUST fail closed
            _git(work, "checkout", "-b", "pr-both-bases", rel_sha)
            _git(work, "merge", "-X", "ours", "--no-ff", "-m", "merge main into release PR", main_sha)
            both_head = _git(work, "rev-parse", "HEAD")
            commits2, err2 = rtgu.resolve_open_pr_replay_commits(
                str(work), both_head, main_sha, pr_number=4002, today_branch=today, squash_clean_base=False,
            )
            self.assertEqual(commits2, [])
            self.assertIsNotNone(err2)
            self.assertIn("diverged_pr_merge_base", err2 or "")

            # 3) Real conflict on shared.md MUST fail rehearsal
            _git(work, "checkout", "-b", "pr-real-conflict", rel_sha)
            (work / "shared.md").write_text("pr-conflicting-edit\n", encoding="utf-8")
            _git(work, "add", "shared.md")
            _git(work, "commit", "-m", "conflicting edit")
            conflict_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/4003/head")

            _git(work, "checkout", "-B", "release-staging/conflict", main_sha)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            pr_bad = CandidatePR(
                number=4003, title="conflict", head_sha=conflict_head,
                created_at="2026-12-11T00:00:00Z", is_draft=False,
                labels=[], checks={}, comments=[], base_branch=today,
            )
            _, surviving = rtog.run_staging_integration_batches(
                gh, str(work), [pr_bad], today,
                main_sha, [], timeout_per_pr=30,
                batch_size=4, ejected=ejected,
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                bisect_batch_fn=lambda items, probe: (items, []),
            )
            self.assertEqual(surviving, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "pre_merge_rehearsal_conflict")

    def test_empty_redundant_cherry_pick_skips_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, work, main_sha, rel_sha = _init_diverged_repo(Path(td))
            _git(work, "checkout", "-b", "dup-branch", main_sha)
            (work / "dup.txt").write_text("same\n", encoding="utf-8")
            _git(work, "add", "dup.txt")
            _git(work, "commit", "-m", "add dup")
            dup_sha = _git(work, "rev-parse", "HEAD")
            # Cherry-picking dup_sha onto dup_sha itself is empty -> must return True without conflict
            self.assertTrue(rtgu.cherry_pick_replay_commits(str(work), [dup_sha]))
            self.assertEqual(_git(work, "rev-parse", "HEAD"), dup_sha)


class TestVerdictParserFalsePositiveFix(unittest.TestCase):
    def test_pr3187_negated_rejection_and_pr3209_domain_state_pass(self) -> None:
        pr3187_reply = (
            "1. Verified all invariants. Minor wording nit in docs.\n"
            "This does not warrant rejecting the PR.\n\n"
            "VERDICT: APPROVE\n"
        )
        ok1, reason1 = rte.parse_strict_final_verdict(pr3187_reply)
        self.assertTrue(ok1, f"expected APPROVE for #3187 prose, got: {reason1}")

        pr3209_reply = (
            "审查结论：APPROVE\n"
            "- Rejected 与 Consolidated 状态机语义完整，覆盖全部边界。\n"
            "- Rejected state transition verified.\n"
            "**FINAL_VERDICT: APPROVE**\n"
        )
        ok2, reason2 = rte.parse_strict_final_verdict(pr3209_reply)
        self.assertTrue(ok2, f"expected APPROVE for #3209 prose, got: {reason2}")

    def test_real_rejections_and_verdict_key_rejected_status_still_fail_closed(self) -> None:
        for bad_reply in [
            "Verdict: REJECTED status\nVERDICT: APPROVE",
            "Cannot merge without rejecting this PR.\nVERDICT: APPROVE",
            "We must reject the PR due to missing tests.\nVERDICT: APPROVE",
            "Does not warrant approving the PR. Verdict: REJECT",
            "审查结论：REJECTED 状态不满足要求\nVERDICT: APPROVE",
        ]:
            ok, _ = rte.parse_strict_final_verdict(bad_reply)
            self.assertFalse(ok, f"expected Fail-Closed rejection for: {bad_reply!r}")


class TestIsolationSlotBudgetAntiStarvation(unittest.TestCase):
    def test_head_of_line_unverified_commits_do_not_starve_max_commits_when_isolating(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "repo"
            work.mkdir()
            _git(work, "init", "-b", "main")
            _git(work, "config", "user.name", "tester")
            _git(work, "config", "user.email", "tester@example.com")
            (work / "init.txt").write_text("0\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "init")
            main_sha = _git(work, "rev-parse", "HEAD")

            shas: List[str] = []
            for idx in range(1, 7):
                (work / f"f{idx}.txt").write_text(f"{idx}\n", encoding="utf-8")
                _git(work, "add", ".")
                _git(work, "commit", "-m", f"feat: commit #{idx} (#{100 + idx})")
                shas.append(_git(work, "rev-parse", "HEAD"))

            bad_set = set(shas[:3])  # First 3 commits unverified -> would starve max_commits=2!
            gh = _FakeGH()
            batch_state: Dict[str, Any] = {}

            def run_audit(batch: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                v = [{"commit": {"sha": s}, "pr_number": 100 + shas.index(s) + 1} for s in batch if s not in bad_set]
                u = [{"commit": {"sha": s}, "pr_number": 100 + shas.index(s) + 1} for s in batch if s in bad_set]
                return v, u

            selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                gh, str(work), main_sha, shas, set(),
                effective_max=2, bridge_expanded=False, isolate_unverified=True,
                get_subject=lambda s: f"feat: commit #{100 + shas.index(s) + 1}",
                get_pr_meta=lambda n: {"comments": [], "mergeCommit": {"oid": shas[n - 101]}},
                resolve_pr_num=lambda s: 100 + shas.index(s) + 1,
                is_bridge=lambda _s: False,
                batch_state=batch_state,
                run_audit_fn=run_audit,
            )
            self.assertEqual([v["commit"]["sha"] for v in verified], shas[3:5])
            self.assertEqual([u["commit"]["sha"] for u in unverified], shas[:3])
            self.assertEqual(selected, shas[:5])
            self.assertTrue(partial)
            self.assertEqual(cut_sha, shas[4])
            self.assertEqual(batch_state["selected_commits"], 5)
            self.assertTrue(batch_state["partial_batch"])

            # Without isolate_unverified=True, MUST NOT expand beyond effective_max=2
            batch_state2: Dict[str, Any] = {}
            sel2, partial2, _, ver2, unver2 = rtsr._audit_with_isolation_slot_budget(
                gh, str(work), main_sha, shas, set(),
                effective_max=2, bridge_expanded=False, isolate_unverified=False,
                get_subject=lambda s: f"feat: commit #{100 + shas.index(s) + 1}",
                get_pr_meta=lambda n: {"comments": [], "mergeCommit": {"oid": shas[n - 101]}},
                resolve_pr_num=lambda s: 100 + shas.index(s) + 1,
                is_bridge=lambda _s: False,
                batch_state=batch_state2,
                run_audit_fn=run_audit,
            )
            self.assertEqual(sel2, shas[:2])
            self.assertEqual(ver2, [])
            self.assertEqual(len(unver2), 2)
            self.assertTrue(partial2)



class TestGeminiNeonAuditHardeningCases(unittest.TestCase):
    def test_missing_today_branch_ref_and_exclude_ref_fail_closed_and_blank_subject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, work, main_sha, rel_sha = _init_diverged_repo(Path(td))
            _git(work, "checkout", "-b", "pr-5001", rel_sha)
            (work / "f1.txt").write_text("1\n", encoding="utf-8")
            _git(work, "add", "f1.txt")
            _git(work, "commit", "-m", "c1")
            (work / "f2.txt").write_text("2\n", encoding="utf-8")
            _git(work, "add", "f2.txt")
            _git(work, "commit", "-m", "c2")
            pr_head = _git(work, "rev-parse", "HEAD")

            # Missing origin/<today_branch> MUST Fail-Closed (never smuggle release/* ancestors)
            c1, err1 = rtgu.resolve_open_pr_replay_commits(
                str(work), pr_head, main_sha, pr_number=5001, today_branch="release/2099-01-01", squash_clean_base=False,
            )
            self.assertEqual(c1, [])
            self.assertIn("missing_today_branch_ref", err1 or "")

            # Missing explicit exclude_refs MUST Fail-Closed
            c2, err2 = rtgu.resolve_open_pr_replay_commits(
                str(work), pr_head, main_sha, pr_number=5001, exclude_refs=("refs/remotes/origin/nonexistent",), squash_clean_base=False,
            )
            self.assertEqual(c2, [])
            self.assertIn("missing_exclude_ref", err2 or "")

            # Whitespace-only subject must not raise IndexError
            c3, err3 = rtgu.resolve_open_pr_replay_commits(
                str(work), pr_head, main_sha, pr_number=5001, subject="   \n  ", today_branch="release/2026-12-11", squash_clean_base=False,
            )
            self.assertIsNone(err3)
            self.assertEqual(len(c3), 1)
            self.assertIn("PR #5001", _git(work, "show", "-s", "--format=%s", c3[0]))

            # Direct _resolve_candidate_commit_shas integration check
            import release_train_promotion_split as rtps
            cand = rtps.PromotionCandidate(sha=pr_head, pr_number=5001, head_sha=pr_head, subject="   ", is_open_pr=True)
            c4, err4 = rtps._resolve_candidate_commit_shas(
                str(work), cand, main_sha, exclude_refs=("refs/remotes/origin/release/2026-12-11",),
            )
            self.assertIsNone(err4)
            self.assertEqual(len(c4), 1)

    def test_multiline_and_json_quoted_verdict_bypasses_fail_closed(self) -> None:
        for bypass_attempt in [
            "This PR is REJECTED\nStatus: APPROVE",
            "- REJECTED\n状态: APPROVE\nVERDICT: APPROVE",
            "Note: does not warrant\nREJECT this PR\nVERDICT: APPROVE",
            '{"verdict": "REJECTED status"}\nVERDICT: APPROVE',
            'Verdict: "REJECTED status"\nVERDICT: APPROVE',
            "Verdict: (REJECTED state)\nVERDICT: APPROVE",
            "Verdict: **REJECTED state**\nVERDICT: APPROVE",
            "**Verdict**: REJECTED status\nVERDICT: APPROVE",
            "**审查结论**：REJECTED 状态不满足要求\nVERDICT: APPROVE",
            "`Verdict`: REJECTED state\nVERDICT: APPROVE",
            '"verdict": "REJECTED status"\nVERDICT: APPROVE',
        ]:
            ok, _ = rte.parse_strict_final_verdict(bypass_attempt)
            self.assertFalse(ok, f"expected Fail-Closed rejection for bypass attempt: {bypass_attempt!r}")

    def test_phase1b_combined_conflict_resets_workspace_and_ejects_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, work, main_sha, rel_sha = _init_diverged_repo(Path(td))
            today = "release/2026-12-11"
            # Two PRs that each apply cleanly individually onto main, but conflict WITH EACH OTHER on app.txt!
            _git(work, "checkout", "-b", "pr-6001", rel_sha)
            (work / "app.txt").write_text("v1-from-6001\n", encoding="utf-8")
            _git(work, "add", "app.txt")
            _git(work, "commit", "-m", "edit app 6001")
            h1 = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/6001/head")

            _git(work, "checkout", "-b", "pr-6002", rel_sha)
            (work / "app.txt").write_text("v1-from-6002\n", encoding="utf-8")
            _git(work, "add", "app.txt")
            _git(work, "commit", "-m", "edit app 6002")
            h2 = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/6002/head")

            _git(work, "checkout", "-B", "release-staging/comb", main_sha)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            prs = [
                CandidatePR(6001, "p6001", h1, "2026-12-11T00:00:00Z", False, [], {}, [], today),
                CandidatePR(6002, "p6002", h2, "2026-12-11T00:00:00Z", False, [], {}, [], today),
            ]
            # Bisect returns both as individually OK (cache miss on combined key -> enters comb_apply_ok path)
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), prs, today, main_sha, [],
                batch_size=2, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                bisect_batch_fn=lambda items, _probe: (list(items), []),
            )
            self.assertEqual(surviving, [])
            self.assertEqual(last_sha, main_sha)
            self.assertEqual(_git(work, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(len(ejected), 2)
            self.assertIn("merge conflict on PR #6002", ejected[0]["reason"])

    def test_slot_budget_with_already_replayed_cross_commit_supersede_and_full_exhaustion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td) / "repo"
            work.mkdir()
            _git(work, "init", "-b", "main")
            _git(work, "config", "user.name", "tester")
            _git(work, "config", "user.email", "tester@example.com")
            (work / "init.txt").write_text("0\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "init")
            main_sha = _git(work, "rev-parse", "HEAD")

            shas: List[str] = []
            for idx in range(1, 5):
                (work / f"k{idx}.txt").write_text(f"{idx}\n", encoding="utf-8")
                _git(work, "add", ".")
                _git(work, "commit", "-m", f"feat: k{idx} (#{200 + idx})")
                shas.append(_git(work, "rev-parse", "HEAD"))

            # shas[0] already replayed; shas[1] is unverified UNTIL shas[3] enters the full batch (cross-commit supersede!)
            already = {shas[0]}
            gh = _FakeGH()
            batch_state: Dict[str, Any] = {}

            def cross_commit_audit(batch: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                has_fixer = shas[3] in batch
                v, u = [], []
                for s in batch:
                    rec = {"commit": {"sha": s}, "pr_number": 200 + shas.index(s) + 1}
                    if s == shas[1] and not has_fixer:
                        u.append(rec)
                    elif s == shas[2]:
                        u.append(rec)
                    else:
                        v.append(rec)
                return v, u

            selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                gh, str(work), main_sha, shas, already,
                effective_max=2, bridge_expanded=False, isolate_unverified=True,
                get_subject=lambda s: f"feat: k (#{200 + shas.index(s) + 1})",
                get_pr_meta=lambda n: {"comments": [], "mergeCommit": {"oid": shas[n - 201]}},
                resolve_pr_num=lambda s: 200 + shas.index(s) + 1,
                is_bridge=lambda _s: False,
                batch_state=batch_state,
                run_audit_fn=cross_commit_audit,
            )
            # Exhausted all 3 pending commits -> partial=False, cut_sha=None, AND shas[1] was rescued by shas[3]!
            self.assertEqual(selected, shas[1:])
            self.assertFalse(partial)
            self.assertIsNone(cut_sha)
            self.assertEqual([v["commit"]["sha"] for v in verified], [shas[1], shas[3]])
            self.assertEqual([u["commit"]["sha"] for u in unverified], [shas[2]])
            self.assertEqual(batch_state["selected_commits"], 3)
            self.assertFalse(batch_state["partial_batch"])


class TestDeferPhase1BStagingCI(unittest.TestCase):
    def test_defer_ci_to_promotion_skips_phase1b_ci_and_rehearses_against_clean_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, work, main_sha, rel_sha = _init_diverged_repo(Path(td))
            today = "release/2026-12-11"

            # Poisoned un-prescreened integrated commit on staging (modifies app.txt)
            _git(work, "checkout", "-B", "release-staging/poisoned", main_sha)
            (work / "app.txt").write_text("poisoned-integrated-edit\n", encoding="utf-8")
            _git(work, "add", "app.txt")
            _git(work, "commit", "-m", "feat: poisoned integrated (#999)")
            poisoned_base = _git(work, "rev-parse", "HEAD")

            # Clean open PR #3347 touches app.txt cleanly relative to main/release, would conflict with poisoned_base
            _git(work, "checkout", "-b", "pr-3347-clean", rel_sha)
            (work / "app.txt").write_text("clean-open-pr-edit\n", encoding="utf-8")
            _git(work, "add", "app.txt")
            _git(work, "commit", "-m", "feat: clean open PR")
            clean_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/3347/head")

            # Conflicting open PR #3549 conflicts with main itself (shared.md) -> MUST still be caught in Phase 1A!
            _git(work, "checkout", "-b", "pr-3549-bad", rel_sha)
            (work / "shared.md").write_text("bad-conflict\n", encoding="utf-8")
            _git(work, "add", "shared.md")
            _git(work, "commit", "-m", "feat: conflicting open PR")
            bad_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/3549/head")

            _git(work, "checkout", "-B", "release-staging/poisoned", poisoned_base)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            push_calls: List[int] = []
            ci_calls: List[str] = []
            prs = [
                CandidatePR(3347, "clean", clean_head, "2026-12-11T00:00:00Z", False, [], {}, [], today),
                CandidatePR(3549, "bad", bad_head, "2026-12-11T00:00:00Z", False, [], {}, [], today),
            ]
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), prs, today, poisoned_base, ["ci"],
                batch_size=4, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: push_calls.append(1),
                wait_for_checks_fn=lambda _fn, sha, **_kw: (ci_calls.append(sha) or True, []),
                defer_ci_to_promotion=True,
                rehearsal_base_sha=main_sha,
            )
            # Zero Phase 1B pushes or CI waits; #3347 survived cleanly; #3549 caught fail-closed in Phase 1A!
            self.assertEqual(push_calls, [])
            self.assertEqual(ci_calls, [])
            self.assertEqual([p.number for p in surviving], [3347])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 3549)
            self.assertEqual(ejected[0]["reason"], "pre_merge_rehearsal_conflict")
            self.assertEqual(last_sha, poisoned_base)
            self.assertEqual(_git(work, "rev-parse", "HEAD"), poisoned_base)

    def test_defer_ci_preserves_open_pr_stacked_on_healthy_integrated_commit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, work, main_sha, rel_sha = _init_diverged_repo(Path(td))
            today = "release/2026-12-11"

            _git(work, "checkout", today)
            (work / "new_module.txt").write_text("line1\n", encoding="utf-8")
            _git(work, "add", "new_module.txt")
            _git(work, "commit", "-m", "feat: integrated A (#700)")
            rel_with_a = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", today)
            _git(work, "fetch", "origin")

            _git(work, "checkout", "-B", "release-staging/with-a", main_sha)
            _git(work, "cherry-pick", rel_with_a)
            integration_base = _git(work, "rev-parse", "HEAD")

            _git(work, "checkout", "-b", "pr-701-stacked", rel_with_a)
            (work / "new_module.txt").write_text("line1\nline2-from-B\n", encoding="utf-8")
            _git(work, "add", "new_module.txt")
            _git(work, "commit", "-m", "feat: extend new_module (#701)")
            head_b = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/701/head")

            _git(work, "checkout", "-B", "release-staging/with-a", integration_base)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            pr_b = CandidatePR(701, "stacked B", head_b, "2026-12-11T00:00:00Z", False, [], {}, [], today)
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), [pr_b], today, integration_base, ["ci"],
                batch_size=4, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: self.fail("must not push in deferred mode"),
                wait_for_checks_fn=lambda *_a, **_kw: self.fail("must not wait CI in deferred mode"),
                defer_ci_to_promotion=True,
                rehearsal_base_sha=main_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([p.number for p in surviving], [701])
            self.assertEqual(last_sha, integration_base)
            self.assertEqual(_git(work, "rev-parse", "HEAD"), integration_base)

    def test_defer_ci_rehearses_clean_pr_based_on_ahead_release_branch_without_false_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bare = tmp / "origin.git"
            work = tmp / "work"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")
            _git(tmp, "clone", str(bare), str(work))
            _git(work, "config", "user.name", "tester")
            _git(work, "config", "user.email", "tester@example.com")

            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "init")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            # release/2026-12-12 is strictly ahead of main with un-integrated commit adding feature_rel.py
            today = "release/2026-12-12"
            _git(work, "checkout", "-b", today, main_sha)
            (work / "feature_rel.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: add feature_rel (#700)")
            rel_x = _git(work, "rev-parse", "HEAD")
            (work / "conflict_target.py").write_text("line = 'release-tip'\n", encoding="utf-8")
            _git(work, "add", "conflict_target.py")
            _git(work, "commit", "-m", "feat: update conflict_target (#701)")
            _git(work, "push", "origin", today)
            _git(work, "fetch", "origin")

            # Clean PR #702 based on rel_x modifies feature_rel.py (not in main_sha or integration_base=main_sha)
            _git(work, "checkout", "-b", "pr-702-clean", rel_x)
            (work / "feature_rel.py").write_text("def hello():\n    return 2\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: update feature_rel (#702)")
            head_clean = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/702/head")

            # Conflicting PR #703 based on rel_x genuinely conflicts with release/2026-12-12 tip (#701)
            _git(work, "checkout", "-b", "pr-703-conflict", rel_x)
            (work / "conflict_target.py").write_text("line = 'pr-conflict'\n", encoding="utf-8")
            _git(work, "add", "conflict_target.py")
            _git(work, "commit", "-m", "feat: conflicting change (#703)")
            head_bad = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/703/head")

            _git(work, "checkout", "-B", "release-staging/base", main_sha)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            prs = [
                CandidatePR(702, "clean on release", head_clean, "2026-12-12T00:00:00Z", False, [], {}, [], today),
                CandidatePR(703, "conflict on release", head_bad, "2026-12-12T00:00:00Z", False, [], {}, [], today),
            ]
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), prs, today, main_sha, ["ci"],
                batch_size=4, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: self.fail("must not push in deferred mode"),
                wait_for_checks_fn=lambda *_a, **_kw: self.fail("must not wait CI in deferred mode"),
                defer_ci_to_promotion=True,
                rehearsal_base_sha=main_sha,
            )
            self.assertEqual([p.number for p in surviving], [702])
            self.assertEqual(ejected, [{"number": 703, "reason": "pre_merge_rehearsal_conflict"}])
            self.assertEqual(last_sha, main_sha)
            self.assertEqual(_git(work, "rev-parse", "HEAD"), main_sha)


    def test_non_deferred_phase1b_defers_today_only_pr_without_secondary_ejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bare = tmp / "origin.git"
            work = tmp / "work"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")
            _git(tmp, "clone", str(bare), str(work))
            _git(work, "config", "user.name", "tester")
            _git(work, "config", "user.email", "tester@example.com")

            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "init")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            today = "release/2026-12-12"
            _git(work, "checkout", "-b", today, main_sha)
            (work / "feature_rel.py").write_text("x = 1\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: add feature_rel (#710)")
            rel_tip = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", today)
            _git(work, "fetch", "origin")

            # Clean PR based on today_branch modifies feature_rel.py (absent from main_sha)
            _git(work, "checkout", "-b", "pr-711", rel_tip)
            (work / "feature_rel.py").write_text("x = 2\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: update feature_rel (#711)")
            pr_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/711/head")

            _git(work, "checkout", "-B", "release-staging/base", main_sha)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            prs = [CandidatePR(711, "update feature_rel", pr_head, "2026-12-12T00:00:00Z", False, [], {}, [], today)]
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), prs, today, main_sha, ["ci"],
                batch_size=4, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: self.fail("deferred PR must not trigger Phase 1B staging push"),
                wait_for_checks_fn=lambda *_a, **_kw: self.fail("deferred PR must not trigger Phase 1B CI"),
                defer_ci_to_promotion=False,
                backlog_ancestor_sha=main_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(gh.ejected, [])
            self.assertEqual(surviving, [])
            self.assertEqual(last_sha, main_sha)

    def test_cherry_picked_staging_last_good_uses_backlog_ancestor_sha_for_today_rehearsal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bare = tmp / "origin.git"
            work = tmp / "work"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")
            _git(tmp, "clone", str(bare), str(work))
            _git(work, "config", "user.name", "tester")
            _git(work, "config", "user.email", "tester@example.com")

            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "init")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            today = "release/2026-12-12"
            _git(work, "checkout", "-b", today, main_sha)
            (work / "c1.txt").write_text("c1\n", encoding="utf-8")
            _git(work, "add", "c1.txt")
            _git(work, "commit", "-m", "feat: c1 (#720)")
            (work / "feature_rel.py").write_text("y = 1\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: feature_rel (#721)")
            rel_tip = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", today)
            _git(work, "fetch", "origin")

            # Clean PR based on today_branch modifies feature_rel.py
            _git(work, "checkout", "-b", "pr-722", rel_tip)
            (work / "feature_rel.py").write_text("y = 2\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: update feature_rel (#722)")
            pr_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/722/head")

            # Simulate cherry-picked staging last_good_sha that diverged from origin/today_branch
            _git(work, "checkout", "-B", "release-staging/base", main_sha)
            (work / "staged_cherry_pick.txt").write_text("picked\n", encoding="utf-8")
            _git(work, "add", "staged_cherry_pick.txt")
            _git(work, "commit", "-m", "chore: cherry-picked staging commit")
            diverged_last_good = _git(work, "rev-parse", "HEAD")

            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            prs = [CandidatePR(722, "update feature_rel", pr_head, "2026-12-12T00:00:00Z", False, [], {}, [], today)]
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), prs, today, diverged_last_good, ["ci"],
                batch_size=4, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: self.fail("must not push"),
                wait_for_checks_fn=lambda *_a, **_kw: self.fail("must not wait"),
                defer_ci_to_promotion=False,
                backlog_ancestor_sha=main_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(gh.ejected, [])
            self.assertEqual(surviving, [])
            self.assertEqual(last_sha, diverged_last_good)

    def test_non_deferred_phase1b_survives_independent_pr_based_on_today_branch_with_diverged_staging(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bare = tmp / "origin.git"
            work = tmp / "work"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")
            _git(tmp, "clone", str(bare), str(work))
            _git(work, "config", "user.name", "tester")
            _git(work, "config", "user.email", "tester@example.com")

            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "init")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            today = "release/2026-12-12"
            _git(work, "checkout", "-b", today, main_sha)
            (work / "feature_rel.py").write_text("z = 1\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: add feature_rel (#730)")
            rel_tip = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", today)
            _git(work, "fetch", "origin")

            # PR based on today_branch modifies an independent file -> replays cleanly onto diverged last_good_sha
            _git(work, "checkout", "-b", "pr-731", rel_tip)
            (work / "independent.py").write_text("ok = True\n", encoding="utf-8")
            _git(work, "add", "independent.py")
            _git(work, "commit", "-m", "feat: add independent (#731)")
            pr_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/731/head")

            # Phase 0 cherry-pick diverges staging last_good_sha from origin/today_branch
            _git(work, "checkout", "-B", "release-staging/base", main_sha)
            (work / "staged_cherry_pick.txt").write_text("picked\n", encoding="utf-8")
            _git(work, "add", "staged_cherry_pick.txt")
            _git(work, "commit", "-m", "chore: phase0 cherry-pick")
            diverged_last_good = _git(work, "rev-parse", "HEAD")

            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            push_calls: List[int] = []
            prs = [CandidatePR(731, "add independent", pr_head, "2026-12-12T00:00:00Z", False, [], {}, [], today)]
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), prs, today, diverged_last_good, ["ci"],
                batch_size=4, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: push_calls.append(1),
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                defer_ci_to_promotion=False,
                backlog_ancestor_sha=main_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(gh.ejected, [])
            self.assertEqual([p.number for p in surviving], [731])
            self.assertEqual(len(push_calls), 1)
            self.assertNotEqual(last_sha, diverged_last_good)
            self.assertTrue((work / "independent.py").exists())

    def test_non_deferred_phase1b_ejects_pr_with_real_today_branch_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bare = tmp / "origin.git"
            work = tmp / "work"
            bare.mkdir()
            _git(bare, "init", "--bare", "-b", "main")
            _git(tmp, "clone", str(bare), str(work))
            _git(work, "config", "user.name", "tester")
            _git(work, "config", "user.email", "tester@example.com")

            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "init")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            today = "release/2026-12-12"
            _git(work, "checkout", "-b", today, main_sha)
            (work / "feature_rel.py").write_text("v = 1\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: add feature_rel (#740)")
            rel_x = _git(work, "rev-parse", "HEAD")
            (work / "feature_rel.py").write_text("v = 2\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: update feature_rel on today (#741)")
            _git(work, "push", "origin", today)
            _git(work, "fetch", "origin")

            # PR based on older today commit genuinely conflicts with both main_sha and today_branch tip
            _git(work, "checkout", "-b", "pr-742", rel_x)
            (work / "feature_rel.py").write_text("v = 999\n", encoding="utf-8")
            _git(work, "add", "feature_rel.py")
            _git(work, "commit", "-m", "feat: conflicting change (#742)")
            pr_head = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "HEAD:refs/pull/742/head")

            _git(work, "checkout", "-B", "release-staging/base", main_sha)
            gh = _FakeGH()
            ejected: List[Dict[str, Any]] = []
            prs = [CandidatePR(742, "conflicting change", pr_head, "2026-12-12T00:00:00Z", False, [], {}, [], today)]
            last_sha, surviving = rtog.run_staging_integration_batches(
                gh, str(work), prs, today, main_sha, ["ci"],
                batch_size=4, timeout_per_pr=30, ejected=ejected,
                push_staging_fn=lambda: self.fail("conflicting PR must not trigger Phase 1B push"),
                wait_for_checks_fn=lambda *_a, **_kw: self.fail("conflicting PR must not trigger Phase 1B CI"),
                defer_ci_to_promotion=False,
                backlog_ancestor_sha=main_sha,
            )
            self.assertEqual(ejected, [{"number": 742, "reason": "pre_merge_rehearsal_conflict"}])
            self.assertEqual(len(gh.ejected), 1)
            self.assertEqual(gh.ejected[0][0], 742)
            self.assertEqual(surviving, [])
            self.assertEqual(last_sha, main_sha)

if __name__ == "__main__":
    unittest.main()
