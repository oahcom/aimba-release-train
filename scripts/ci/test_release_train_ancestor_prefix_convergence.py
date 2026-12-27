"""Real-Git regression tests for Stage 0B-6 ancestor-prefix pseudo add/add convergence."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import hashlib
import json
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


def _make_verified_item(
    sha: str, pr_number: int, *, body: str = "Fix body", combine_with: Sequence[str] = (),
) -> Dict[str, Any]:
    review_ev: Dict[str, Any] = {
        "verified_head_sha": sha,
        "verified_pr_body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    if combine_with:
        review_ev["combine_with_commits"] = list(combine_with)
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
            "createdAt": "2026-12-26T00:00:00Z",
            "mergedAt": "2026-12-26T00:00:00Z",
        },
        "review_evidence": review_ev,
    }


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

    def test_e_release_train_bot_committer_null_trusted_deterministic_ours(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, _ = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            evidence_v1 = "---\nsteward: NOT_ASSIGNED\n---\n# evidence\n"
            evidence_v2 = '---\nsteward: "Architecture Governance"\n---\n# evidence\n'

            _git(work, "checkout", rel_branch)
            (work / "evidence.md").write_text(evidence_v1, encoding="utf-8")
            _git(work, "add", "evidence.md")
            _git(work, "commit", "-m", "docs: add evidence")
            (work / "evidence.md").write_text(evidence_v2, encoding="utf-8")
            _git(work, "add", "evidence.md")
            _git(work, "commit", "-m", "docs: evolve evidence")
            rel_tip = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", rel_branch)

            _git(work, "checkout", "main")
            (work / "evidence.md").write_text(evidence_v1, encoding="utf-8")
            _git(work, "add", "evidence.md")
            _git(work, "commit", "-m", "docs: add evidence main")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            canonical_payload = json.dumps({
                "author": {"login": "oahcom0831-design"},
                "committer": None,
                "commit": {
                    "author": {"name": "oahcom0831", "email": "oahcom0831@gmail.com"},
                    "committer": {"name": "aimba-release-train", "email": "release-train@aimba.local"},
                },
            })
            forged_payload = json.dumps({
                "author": None,
                "committer": None,
                "commit": {
                    "author": {"name": "aimba-release-train", "email": "attacker@evil.example"},
                    "committer": {"name": "aimba-release-train", "email": "release-train@aimba.local"},
                },
            })
            pushed: Dict[str, str] = {}

            def _run(payload: str, ai_calls: List[int]) -> Any:
                gh_run = lambda argv, timeout=None: subprocess.CompletedProcess(argv, 0, payload, "")
                return msync.sync_main_to_active_release(
                    "oahcom/AiMemoryBrainArchitecture", work,
                    active_release_branch=rel_branch, required_checks=REQUIRED_CHECKS,
                    trusted_logins=("oahcom0831-design", "aimba-release-train"),
                    find_open_sync_pr_fn=lambda *_a: None,
                    push_sync_branch_fn=lambda _wt, *, sync_branch, commit_sha: pushed.update(sha=commit_sha),
                    create_or_update_pr_fn=lambda *_a, **_kw: 888,
                    gh_run_fn=gh_run,
                    ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
                )

            # Forged/unmapped non-canonical bot email is still untrusted -> falls through to AI.
            ai_calls: List[int] = []
            res_forged = _run(forged_payload, ai_calls)
            self.assertEqual(res_forged.action, "conflict_resolution_failed")
            self.assertEqual(ai_calls, [1])
            self.assertNotIn("sha", pushed)

            # Canonical release-train committer (GitHub committer=null) is trusted -> --ours, 0 AI calls.
            ai_calls.clear()
            res = _run(canonical_payload, ai_calls)
            self.assertEqual(res.action, "pr_created")
            self.assertEqual(res.pr_number, 888)
            self.assertFalse(res.had_conflicts)
            self.assertEqual(ai_calls, [])
            sha = pushed["sha"]
            self.assertEqual(_git(work, "rev-list", "--parents", "-n", "1", sha).split(), [sha, rel_tip])
            self.assertEqual(_git(work, "show", f"{sha}:evidence.md") + "\n", evidence_v2)
            self.assertEqual(
                _git(work, "rev-parse", f"{sha}^{{tree}}"),
                _git(work, "rev-parse", f"{rel_tip}^{{tree}}"),
            )
            self.assertIn(f"Synced-Main-SHA: {main_sha}", _git(work, "show", "-s", "--format=%B", sha))
            self.assertTrue(_git(work, "show", "-s", "--format=%ae", sha).endswith("@users.noreply.github.com"))


class TestStage0B6bCombineExistingFileAncestorConvergence(unittest.TestCase):
    """Stage 0B-6b Fail-Closed tests for Combine replay on existing merge-base files."""

    def test_e_positive_combine_existing_file_v0_v1_v2_phase0_and_main_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, _ = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            big_v0 = ("# existing v0 line\n" * 2800)
            big_v1 = ("# existing v1 line\n" * 2800)
            big_v2 = ("# existing v2 line\n" * 2800)
            self.assertGreater(len(big_v0), msync.MAX_CONFLICT_FILE_CHARS)

            # Add oversized existing file to merge-base (both main and release start here)
            _git(work, "checkout", "main")
            (work / "existing_big.py").write_text(big_v0, encoding="utf-8")
            _git(work, "add", "existing_big.py")
            _git(work, "commit", "-m", "chore: seed existing_big v0")
            mb_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")
            _git(work, "checkout", "-B", rel_branch, mb_sha)
            _git(work, "push", "--force", "origin", rel_branch)

            # Release linear evolution: v0 -> v1 (#3918) + companion (#4866) -> v2 (#4001)
            (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
            (work / "existing_big.py").write_text(big_v1, encoding="utf-8")
            _git(work, "add", "base.txt", "existing_big.py")
            _git(work, "commit", "-m", "feat: evolve existing files to v1 (#3918)")
            s1 = _git(work, "rev-parse", "HEAD")

            (work / "companion.py").write_text("COMPANION = 4866\n", encoding="utf-8")
            _git(work, "add", "companion.py")
            _git(work, "commit", "-m", f"feat: companion (#4866)\n\nAimba-Combine-With-Commit: {s1}")
            c_sha = _git(work, "rev-parse", "HEAD")

            (work / "base.txt").write_text("base-v2\n", encoding="utf-8")
            (work / "existing_big.py").write_text(big_v2, encoding="utf-8")
            _git(work, "add", "base.txt", "existing_big.py")
            _git(work, "commit", "-m", "feat: evolve existing files to v2 (#4001)")
            rel_tip = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", rel_branch)

            # Phase 0: Combine replay (#3918 + #4866) onto main (mb_sha)
            _git(work, "checkout", "main")
            run_git = _make_run_git(work)
            item_3918 = _make_verified_item(s1, 3918)
            item_4866 = _make_verified_item(
                c_sha, 4866,
                body=f"Companion\n\nAimba-Combine-With-Commit: {s1}\n",
                combine_with=[s1],
            )
            replayed, ejected = rtgu.replay_verified_commits(
                [item_3918, item_4866], run_git, convergence_ref=rel_tip,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 2)
            self.assertTrue(all(r.get("combine_with_commit_replay") for r in replayed))
            self.assertEqual((work / "base.txt").read_text(encoding="utf-8"), "base-v1\n")
            self.assertEqual((work / "existing_big.py").read_text(encoding="utf-8"), big_v1)
            self.assertEqual((work / "companion.py").read_text(encoding="utf-8"), "COMPANION = 4866\n")

            # Land on origin/main and run main_sync -> deterministic --ours keeps v2, 0 conflicts, 0 AI calls
            _git(work, "push", "origin", "main")
            ai_calls: List[int] = []
            pushed: Dict[str, str] = {}

            def _capture_push(wt_dir: Path, *, sync_branch: str, commit_sha: str) -> None:
                pushed["base"] = _git(wt_dir, "show", f"{commit_sha}:base.txt")
                pushed["big"] = _git(wt_dir, "show", f"{commit_sha}:existing_big.py")
                pushed["companion"] = _git(wt_dir, "show", f"{commit_sha}:companion.py")

            res = msync.sync_main_to_active_release(
                "oahcom/AiMemoryBrainArchitecture",
                work,
                active_release_branch=rel_branch,
                required_checks=REQUIRED_CHECKS,
                find_open_sync_pr_fn=lambda *_a: None,
                push_sync_branch_fn=_capture_push,
                create_or_update_pr_fn=lambda *_a, **_kw: 888,
                verify_commit_trusted_fn=lambda _sha: True,
                ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
            )
            self.assertEqual(res.action, "pr_created")
            self.assertEqual(res.pr_number, 888)
            self.assertFalse(res.had_conflicts)
            self.assertEqual(ai_calls, [])
            self.assertEqual(pushed["base"], "base-v2")
            self.assertEqual(pushed["big"] + "\n", big_v2)
            self.assertEqual(pushed["companion"], "COMPANION = 4866")

    def test_f_negative_plain_single_commit_existing_file_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, base_sha = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            _git(work, "checkout", rel_branch)
            (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: modify existing base.txt v1 (#3918)")
            s1 = _git(work, "rev-parse", "HEAD")
            (work / "base.txt").write_text("base-v2\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: evolve base.txt v2 (#4001)")
            rel_tip = _git(work, "rev-parse", "HEAD")

            _git(work, "checkout", "-B", "staging-single-existing", base_sha)
            run_git = _make_run_git(work)
            replayed, ejected = rtgu.replay_verified_commits(
                [{"pr_number": 3918, "commit": {"sha": s1}}],
                run_git,
                convergence_ref=rel_tip,
            )
            self.assertEqual(replayed, [])
            self.assertTrue(any("merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in ejected))

    def test_g_negative_combine_existing_file_main_hotfix_divergence_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, base_sha = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            _git(work, "checkout", rel_branch)
            (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: base v1 (#3918)")
            s1 = _git(work, "rev-parse", "HEAD")
            (work / "companion.py").write_text("C = 1\n", encoding="utf-8")
            _git(work, "add", "companion.py")
            _git(work, "commit", "-m", "feat: companion (#4866)")
            c_sha = _git(work, "rev-parse", "HEAD")
            (work / "base.txt").write_text("base-v2\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: base v2 (#4001)")
            rel_tip = _git(work, "rev-parse", "HEAD")

            # origin/main independently hotfixed base.txt (base_head:base.txt != mb:base.txt)
            _git(work, "checkout", "-B", "main-hotfix", base_sha)
            (work / "base.txt").write_text("main-independent-hotfix\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "fix: main hotfix on base.txt")
            main_hotfix_head = _git(work, "rev-parse", "HEAD")

            # Synthetic combine commit on top of main_hotfix_head sets HEAD:base.txt == s1:base.txt
            (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
            (work / "companion.py").write_text("C = 1\n", encoding="utf-8")
            _git(work, "add", "base.txt", "companion.py")
            _git(work, "commit", "-m", f"feat: combine\n\nMembers: {s1} {c_sha}")
            comb_sha = _git(work, "rev-parse", "HEAD")

            run_git = _make_run_git(work)
            comb_item: Dict[str, Any] = {
                "pr_number": 3918,
                "commit": {"sha": s1},
                "combine_member_shas": [s1, c_sha],
                "replayed_sha": comb_sha,
                "combined_bundle_replay": True,
                "combine_with_commit_replay": True,
            }
            ejected: List[Dict[str, Any]] = []
            surviving = rtgu._isolate_convergence_conflicts(
                rel_tip, main_hotfix_head, False, set(), [comb_item], ejected, run_git,
                verified=[comb_item],
            )
            self.assertEqual(surviving, [])
            self.assertTrue(any("merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in ejected))

    def test_h_negative_combine_existing_file_tampered_head_or_non_mb_parent_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, work, base_sha = _init_repo_with_origin(Path(tmp))
            rel_branch = "release/2026-12-26"
            _git(work, "checkout", rel_branch)
            (work / "base.txt").write_text("base-v0.5\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: intermediate v0.5 (#3900)")
            s0 = _git(work, "rev-parse", "HEAD")
            (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: step v1 whose parent is s0 not mb (#3918)")
            s1 = _git(work, "rev-parse", "HEAD")
            (work / "companion.py").write_text("C = 1\n", encoding="utf-8")
            _git(work, "add", "companion.py")
            _git(work, "commit", "-m", "feat: companion (#4866)")
            c_sha = _git(work, "rev-parse", "HEAD")
            (work / "base.txt").write_text("base-v2\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: evolve v2 (#4001)")
            rel_tip = _git(work, "rev-parse", "HEAD")

            run_git = _make_run_git(work)

            # (h1) Tampered HEAD: HEAD:base.txt != s0:base.txt -> MUST fail closed
            _git(work, "checkout", "-B", "staging-tampered-existing", base_sha)
            (work / "base.txt").write_text("base-v3-tampered\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", f"feat: tampered combine\n\nMembers: {s0} {c_sha}")
            tampered_sha = _git(work, "rev-parse", "HEAD")
            tampered_item: Dict[str, Any] = {
                "pr_number": 3900,
                "commit": {"sha": s0},
                "combine_member_shas": [s0, c_sha],
                "replayed_sha": tampered_sha,
                "combined_bundle_replay": True,
                "combine_with_commit_replay": True,
            }
            ejected_1: List[Dict[str, Any]] = []
            surv_1 = rtgu._isolate_convergence_conflicts(
                rel_tip, base_sha, False, set(), [tampered_item], ejected_1, run_git,
                verified=[tampered_item],
            )
            self.assertEqual(surv_1, [])
            self.assertTrue(any("merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in ejected_1))

            # (h2) S^1:base.txt != mb:base.txt (s1^1 == s0 has v0.5, not mb's v0) -> MUST fail closed
            _git(work, "checkout", "-B", "staging-non-mb-parent", base_sha)
            (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
            (work / "companion.py").write_text("C = 1\n", encoding="utf-8")
            _git(work, "add", "base.txt", "companion.py")
            _git(work, "commit", "-m", f"feat: combine s1+c\n\nMembers: {s1} {c_sha}")
            non_mb_sha = _git(work, "rev-parse", "HEAD")
            non_mb_item: Dict[str, Any] = {
                "pr_number": 3918,
                "commit": {"sha": s1},
                "combine_member_shas": [s1, c_sha],
                "replayed_sha": non_mb_sha,
                "combined_bundle_replay": True,
                "combine_with_commit_replay": True,
            }
            ejected_2: List[Dict[str, Any]] = []
            surv_2 = rtgu._isolate_convergence_conflicts(
                rel_tip, base_sha, False, set(), [non_mb_item], ejected_2, run_git,
                verified=[non_mb_item],
            )
            self.assertEqual(surv_2, [])
            self.assertTrue(any("merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in ejected_2))


    def test_i_negative_plain_combined_bundle_without_explicit_combine_with_commit_still_fails_closed(self) -> None:
        """Plain auto-folded combined_bundle_replay (without explicit combine_with_commit_replay) fails closed on existing files."""
        with tempfile.TemporaryDirectory() as tmp:
            _, work, base_sha = _init_repo_with_origin(Path(tmp))
            _git(work, "checkout", "release/2026-12-26")
            (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: edit existing base.txt (#301)")
            s1 = _git(work, "rev-parse", "HEAD")
            (work / "base.txt").write_text("base-v2\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-m", "feat: evolve base.txt (#305)")
            rel_tip = _git(work, "rev-parse", "HEAD")

            _git(work, "checkout", "-B", "staging-plain-bundle", base_sha)
            _git(work, "cherry-pick", s1)
            replayed_sha = _git(work, "rev-parse", "HEAD")
            run_git = _make_run_git(work)
            plain_bundle_item = {
                "pr_number": 301,
                "commit": {"sha": s1},
                "replayed_sha": replayed_sha,
                "combined_bundle_replay": True,
                "combined_bundle_anchor_sha": s1,
            }
            filtered = rtgu._filter_release_ancestor_prefix_conflicts(
                ["base.txt"], rel_tip, [plain_bundle_item], run_git, base_head=base_sha,
            )
            self.assertEqual(filtered, ["base.txt"])

if __name__ == "__main__":
    unittest.main()
