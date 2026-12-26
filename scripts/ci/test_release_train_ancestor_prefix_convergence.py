"""Real-Git regression tests for Stage 0B-6 ancestor-prefix pseudo add/add convergence."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Sequence

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import release_train_git_utils as rtgu
import release_train_main_sync as msync

REQUIRED_CHECKS = ("ci/test",)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd), text=True, capture_output=True, check=True,
    )
    return proc.stdout.strip()


def _make_run_git(cwd: Path) -> Callable[[Sequence[str]], subprocess.CompletedProcess[str]]:
    def _run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args], cwd=str(cwd), text=True, capture_output=True, check=False,
        )
    return _run


def _init_repo_with_origin(root: Path, release_branch: str = "release/2026-12-26") -> tuple[Path, Path, str]:
    origin = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(origin))
    _git(root, "clone", str(origin), str(work))
    _git(work, "checkout", "-b", "main")
    _git(work, "config", "user.name", "Test User")
    _git(work, "config", "user.email", "test@example.com")
    (work / "base.txt").write_text("base\n", encoding="utf-8")
    _git(work, "add", "base.txt")
    _git(work, "commit", "-m", "chore: base")
    base_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "-u", "origin", "main")
    _git(work, "checkout", "-b", release_branch, base_sha)
    _git(work, "push", "-u", "origin", release_branch)
    _git(work, "checkout", "main")
    return origin, work, base_sha


class TestPhase0AncestorPrefixConvergence(unittest.TestCase):
    """Phase 0 (_filter_release_ancestor_prefix_conflicts + replay_verified_commits) tests."""

    def test_a_positive_single_and_combine_pseudo_add_add_exempted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, base_sha = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            _git(work, "checkout", rel_branch)
            (work / "new_mod.py").write_text("VERSION = 'v1'\n", encoding="utf-8")
            (work / "docs_中文.txt").write_text("中文-v1\n", encoding="utf-8")
            _git(work, "add", "new_mod.py", "docs_中文.txt")
            _git(work, "commit", "-m", "feat: add new_mod (#3918)")
            s1 = _git(work, "rev-parse", "HEAD")

            (work / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8")
            _git(work, "add", "extra.py")
            _git(work, "commit", "-m", "feat: companion (#4866)")
            c_sha = _git(work, "rev-parse", "HEAD")

            (work / "new_mod.py").write_text("VERSION = 'v2-evolved'\n", encoding="utf-8")
            (work / "docs_中文.txt").write_text("中文-v2-evolved\n", encoding="utf-8")
            _git(work, "add", "new_mod.py", "docs_中文.txt")
            _git(work, "commit", "-m", "feat: evolve new_mod (#4001)")
            rel_tip = _git(work, "rev-parse", "HEAD")

            # Case 1: direct replay of S1 onto staging (base_sha)
            _git(work, "checkout", "-B", "staging-single", base_sha)
            run_git = _make_run_git(work)
            replayed, ejected = rtgu.replay_verified_commits(
                [{"pr_number": 3918, "commit": {"sha": s1}}],
                run_git,
                convergence_ref=rel_tip,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 1)
            self.assertEqual((work / "new_mod.py").read_text(encoding="utf-8"), "VERSION = 'v1'\n")

            # Direct unit check on non-ASCII path with -z safe ls-tree
            remaining = rtgu._filter_release_ancestor_prefix_conflicts(
                ["new_mod.py", "docs_中文.txt"], rel_tip, replayed, run_git,
            )
            self.assertEqual(remaining, [])

            # Case 2: Combine(S1, C) synthetic combine commit referencing S1 + C in message/member list
            _git(work, "checkout", "-B", "staging-combine", base_sha)
            _git(work, "cherry-pick", "--no-commit", s1, c_sha)
            _git(work, "commit", "-m", f"feat: combine 3918+4866\n\nMembers: {s1} {c_sha}")
            comb_sha = _git(work, "rev-parse", "HEAD")
            comb_item: Dict[str, Any] = {
                "pr_number": 3918,
                "commit": {"sha": comb_sha},
                "combine_member_shas": [s1, c_sha],
                "replayed_sha": comb_sha,
                "combined_bundle_replay": True,
            }
            ejected_comb: List[Dict[str, Any]] = []
            surviving = rtgu._isolate_convergence_conflicts(
                rel_tip, base_sha, False, set(), [comb_item], ejected_comb, run_git,
                verified=[comb_item],
            )
            self.assertEqual(ejected_comb, [])
            self.assertIsNotNone(surviving)
            self.assertEqual(len(surviving or []), 1)

    def test_b_negative_tampered_head_non_ancestor_and_diverged_main_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, base_sha = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            _git(work, "checkout", rel_branch)
            (work / "f.py").write_text("v1\n", encoding="utf-8")
            _git(work, "add", "f.py")
            _git(work, "commit", "-m", "feat: add f v1 (#3918)")
            s1 = _git(work, "rev-parse", "HEAD")

            (work / "f.py").write_text("v2\n", encoding="utf-8")
            _git(work, "add", "f.py")
            _git(work, "commit", "-m", "feat: evolve f v2 (#4001)")
            rel_tip = _git(work, "rev-parse", "HEAD")

            # (b1) HEAD:f tampered to diverged v3 -> MUST fail closed
            _git(work, "checkout", "-B", "staging-tampered", base_sha)
            (work / "f.py").write_text("v3-tampered\n", encoding="utf-8")
            _git(work, "add", "f.py")
            _git(work, "commit", "-m", "feat: tampered v3")
            tampered_head = _git(work, "rev-parse", "HEAD")
            run_git = _make_run_git(work)
            ejected_1: List[Dict[str, Any]] = []
            surv_1 = rtgu._isolate_convergence_conflicts(
                rel_tip, base_sha, False, set(),
                [{"pr_number": 3918, "commit": {"sha": s1}, "replayed_sha": tampered_head}],
                ejected_1, run_git,
                verified=[{"pr_number": 3918, "commit": {"sha": s1}}],
            )
            self.assertEqual(surv_1, [])
            self.assertTrue(any("merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in ejected_1))

            # (b2) S_side is NOT an ancestor of release (on a side branch) -> MUST fail closed
            _git(work, "checkout", "-B", "side-branch", base_sha)
            (work / "f.py").write_text("v1\n", encoding="utf-8")
            _git(work, "add", "f.py")
            _git(work, "commit", "-m", "feat: side commit with same content")
            s_side = _git(work, "rev-parse", "HEAD")
            _git(work, "checkout", "-B", "staging-non-anc", base_sha)
            replayed_2, ejected_2 = rtgu.replay_verified_commits(
                [{"pr_number": 9999, "commit": {"sha": s_side}}],
                run_git,
                convergence_ref=rel_tip,
            )
            self.assertEqual(replayed_2, [])
            self.assertTrue(any("merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in ejected_2))

            # (b3) main independently modified existing file base.txt -> MUST fail closed
            _git(work, "checkout", rel_branch)
            (work / "base.txt").write_text("rel-step1\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: rel step1")
            s_base1 = _git(work, "rev-parse", "HEAD")
            (work / "base.txt").write_text("rel-step2\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: rel step2")
            rel_tip_b3 = _git(work, "rev-parse", "HEAD")

            _git(work, "checkout", "-B", "staging-main-mod", base_sha)
            (work / "base.txt").write_text("main-independent-hotfix\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "fix: main independent edit")
            main_mod_base = _git(work, "rev-parse", "HEAD")
            ejected_3: List[Dict[str, Any]] = []
            # Even if s_base1 is listed in replayed, HEAD:base.txt != s_base1:base.txt -> blocked
            surv_3 = rtgu._isolate_convergence_conflicts(
                rel_tip_b3, main_mod_base, False, set(),
                [{"pr_number": 5001, "commit": {"sha": s_base1}, "replayed_sha": main_mod_base}],
                ejected_3, run_git,
                verified=[{"pr_number": 5001, "commit": {"sha": s_base1}}],
            )
            self.assertEqual(surv_3, [])
            self.assertTrue(any("merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in ejected_3))


class TestMainSyncAncestorPrefixConvergence(unittest.TestCase):
    """main_sync deterministic ancestor-prefix convergence and Fail-Closed tests."""

    def test_c_positive_oversized_file_keeps_release_v2_with_zero_ai_and_zero_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, base_sha = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            v1_content = ("# v1 line\n" * 2800)  # > 25,000 bytes (> MAX_CONFLICT_FILE_CHARS)
            v2_content = ("# v2 evolved line\n" * 2800)
            self.assertGreater(len(v1_content), msync.MAX_CONFLICT_FILE_CHARS)
            self.assertGreater(len(v2_content), msync.MAX_CONFLICT_FILE_CHARS)

            _git(work, "checkout", rel_branch)
            (work / "big_new.py").write_text(v1_content, encoding="utf-8")
            _git(work, "add", "big_new.py")
            _git(work, "commit", "-m", "feat: add big_new v1 (#3918)")
            s1 = _git(work, "rev-parse", "HEAD")

            (work / "big_new.py").write_text(v2_content, encoding="utf-8")
            _git(work, "add", "big_new.py")
            _git(work, "commit", "-m", "feat: evolve big_new v2 (#4001)")
            _git(work, "push", "origin", rel_branch)

            # main lands big_new.py(v1) as a combine/batch commit (plus another file so not mid-relay skip)
            _git(work, "checkout", "main")
            (work / "big_new.py").write_text(v1_content, encoding="utf-8")
            (work / "main_note.txt").write_text("batch-note\n", encoding="utf-8")
            _git(work, "add", "big_new.py", "main_note.txt")
            _git(work, "commit", "-m", f"feat: combine batch (#3918 + #4866)\n\nCombine: {s1}")
            _git(work, "push", "origin", "main")

            ai_calls: List[int] = []
            pushed_commits: Dict[str, str] = {}

            def _capture_push(wt_dir: Path, *, sync_branch: str, commit_sha: str) -> None:
                pushed_commits["sha"] = commit_sha
                pushed_commits["big_new"] = _git(wt_dir, "show", f"{commit_sha}:big_new.py")
                pushed_commits["main_note"] = _git(wt_dir, "show", f"{commit_sha}:main_note.txt")

            res = msync.sync_main_to_active_release(
                "oahcom/AiMemoryBrainArchitecture",
                work,
                active_release_branch=rel_branch,
                required_checks=REQUIRED_CHECKS,
                find_open_sync_pr_fn=lambda *_a: None,
                push_sync_branch_fn=_capture_push,
                create_or_update_pr_fn=lambda *_a, **_kw: 777,
                verify_commit_trusted_fn=lambda _sha: True,
                ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
            )
            self.assertEqual(res.action, "pr_created")
            self.assertEqual(res.pr_number, 777)
            self.assertFalse(res.had_conflicts)
            self.assertEqual(ai_calls, [])
            self.assertEqual(pushed_commits["big_new"] + "\n", v2_content)
            self.assertEqual(pushed_commits["main_note"], "batch-note")

    def test_d_negative_real_diverged_hotfix_and_untrusted_commit_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, _ = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            v1_content = ("# v1 line\n" * 2800)
            v2_content = ("# v2 evolved line\n" * 2800)
            v3_hotfix = ("# v3 diverged hotfix\n" * 2800)

            _git(work, "checkout", rel_branch)
            (work / "big_new.py").write_text(v1_content, encoding="utf-8")
            _git(work, "add", "big_new.py")
            _git(work, "commit", "-m", "feat: add big_new v1 (#3918)")
            _git(work, "add", "big_new.py")
            (work / "big_new.py").write_text(v2_content, encoding="utf-8")
            _git(work, "add", "big_new.py")
            _git(work, "commit", "-m", "feat: evolve big_new v2 (#4001)")
            _git(work, "push", "origin", rel_branch)

            # (d1) Untrusted commit on main with v1 -> MUST fail closed (conflict_file_too_large, 0 AI calls)
            _git(work, "checkout", "main")
            (work / "big_new.py").write_text(v1_content, encoding="utf-8")
            _git(work, "add", "big_new.py")
            _git(work, "commit", "-m", "feat: untrusted v1 landing")
            _git(work, "push", "origin", "main")

            ai_calls: List[int] = []
            res_untrusted = msync.sync_main_to_active_release(
                "oahcom/AiMemoryBrainArchitecture",
                work,
                active_release_branch=rel_branch,
                required_checks=REQUIRED_CHECKS,
                find_open_sync_pr_fn=lambda *_a: None,
                verify_commit_trusted_fn=lambda _sha: False,
                ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
            )
            self.assertEqual(res_untrusted.action, "conflict_file_too_large")
            self.assertTrue(res_untrusted.had_conflicts)
            self.assertEqual(ai_calls, [])

            # (d2) Trusted commit on main with genuine diverged hotfix v3 -> MUST fail closed
            (work / "big_new.py").write_text(v3_hotfix, encoding="utf-8")
            _git(work, "add", "big_new.py")
            _git(work, "commit", "-m", "fix: genuine diverged hotfix v3")
            _git(work, "push", "origin", "main")

            res_hotfix = msync.sync_main_to_active_release(
                "oahcom/AiMemoryBrainArchitecture",
                work,
                active_release_branch=rel_branch,
                required_checks=REQUIRED_CHECKS,
                find_open_sync_pr_fn=lambda *_a: None,
                verify_commit_trusted_fn=lambda _sha: True,
                ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
            )
            self.assertEqual(res_hotfix.action, "conflict_file_too_large")
            self.assertTrue(res_hotfix.had_conflicts)
            self.assertEqual(ai_calls, [])


if __name__ == "__main__":
    unittest.main()
