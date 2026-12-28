"""Real-git integration and unit tests for fail-closed tree-equivalent squash prefix skip."""
from __future__ import annotations

import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any, List, Optional, Sequence

from scripts.ci._release_train_tree_prefix_skip import _find_tree_equivalent_squash_prefix_shas
from scripts.ci.release_train_integration import initialize_staging_branch
from scripts.ci.release_train_selection_replay import _find_already_replayed_shas

REL_BRANCH = "release/2026-12-18"
REL_REF = f"refs/heads/{REL_BRANCH}"


class _LocalGh:
    """Thin real-git runner matching GhClient._run for integration tests."""

    def __init__(self, work: Path) -> None:
        self.work = str(work)

    def _run(self, args: Sequence[str], cwd: Optional[str] = None, **_kw: Any) -> str:
        proc = subprocess.run(
            list(args), cwd=cwd or self.work, text=True, capture_output=True, timeout=60,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"{args} failed (rc={proc.returncode}): {proc.stderr}")
        return proc.stdout


class _GitHarness:
    """Real temporary git repository helper (no mocked git semantics)."""

    def __init__(self, root: Path) -> None:
        self.work = root / "repo"
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git("config", "user.name", "ART Tree Prefix Test")
        self.git("config", "user.email", "art-tree-prefix@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit("shared.txt", "line0\n", "chore: initial base")

    def git(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True, timeout=60)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
        return proc.stdout.strip()

    def run_git(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True, timeout=60)

    def commit(self, filename: str, content: str, message: str) -> str:
        target = self.work / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.git("add", filename)
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")


class TreeEquivalentSquashPrefixSkipRealGitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="art-tree-prefix-")
        self.root = Path(self._tmp.name)
        self.repo = _GitHarness(self.root)
        self.gh = _LocalGh(self.repo.work)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_skips_squash_prefix_matching_strict_main_ancestor_and_replays_tail_cleanly(self) -> None:
        # Build release branch with 3 pre-squash commits touching shared.txt sequentially.
        self.repo.git("checkout", "-q", "-b", REL_BRANCH)
        c1 = self.repo.commit("shared.txt", "line0\nstep1\n", "feat: part 1 (#3259)")
        c2 = self.repo.commit("shared.txt", "line0\nstep1\nstep2\n", "feat: part 2 (#3883)")
        c3 = self.repo.commit("shared.txt", "line0\nstep1\nstep2\nstep3\n", "feat: part 3 (#3214)")

        # Squash-promote c1..c3 onto main with NO cherry-pick footer (100% byte-identical tree).
        self.repo.git("checkout", "-q", "main")
        self.repo.git("merge", "--squash", "-q", c3)
        self.repo.git("commit", "-q", "-m", "release(2026-12-11): promote verified release (#3884)")
        squash_on_main = self.repo.git("rev-parse", "HEAD")

        # Sanity check with real git rev-parse: trees match byte-for-byte.
        self.assertEqual(
            self.repo.git("rev-parse", f"{c3}^{{tree}}"),
            self.repo.git("rev-parse", f"{squash_on_main}^{{tree}}"),
        )

        # Advance main further on shared.txt so squash_on_main is a STRICT ancestor of main,
        # and replaying c1 onto main would cause a real git cherry-pick conflict.
        main_head = self.repo.commit(
            "shared.txt", "line0\nstep1\nstep2\nstep3\nmain_followup\n", "fix: post-promotion edit (#4190)",
        )

        # Add post-squash commit c4 on release branch.
        self.repo.git("checkout", "-q", REL_BRANCH)
        c4 = self.repo.commit("after_squash.txt", "new feature\n", "feat: after squash (#4200)")

        raw = self.repo.git("rev-list", "--first-parent", "--reverse", f"{main_head}..{REL_REF}").splitlines()
        self.assertEqual(raw, [c1, c2, c3, c4])

        # Reproducing the root cause: without raw_commit_shas, footer/patch-id detection skips nothing.
        legacy_already = _find_already_replayed_shas(
            self.gh, str(self.repo.work), main_head, raw[0], candidate_shas=set(raw),
        )
        self.assertEqual(legacy_already, set())

        # With tree-equivalent prefix skip enabled, MAIN..c3 is skipped and structured log is emitted.
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            already = _find_already_replayed_shas(
                self.gh, str(self.repo.work), main_head, raw[0],
                candidate_shas=set(raw), raw_commit_shas=raw,
            )

        self.assertEqual(already, {c1, c2, c3})
        pending = [s for s in raw if s not in already]
        self.assertEqual(pending, [c4])

        log_output = stderr_buf.getvalue()
        self.assertIn("event=replay_skipped_tree_equivalent_prefix", log_output)
        self.assertIn("skipped_count=3", log_output)
        self.assertIn(f"cutoff_sha={c3[:12]}", log_output)
        self.assertIn(f"main_match_sha={squash_on_main[:12]}", log_output)
        self.assertIn("matched_is_main_head=False", log_output)

        # Real git cherry-pick via initialize_staging_branch replays only c4 cleanly onto main_head.
        verified = [{"pr_number": 4200, "commit": {"sha": c4}}]
        staging_head, replayed, ejections = initialize_staging_branch(
            "staging-verify", main_head, verified, self.repo.run_git,
            integration_ref=None, has_unverified=False, convergence_ref=REL_REF,
        )
        self.assertEqual(ejections, [])
        self.assertEqual(len(replayed), 1)
        self.assertEqual(self.repo.git("show", f"{staging_head}:shared.txt"), "line0\nstep1\nstep2\nstep3\nmain_followup")
        self.assertEqual(self.repo.git("show", f"{staging_head}:after_squash.txt"), "new feature")

    def test_skips_prefix_matching_main_head_directly(self) -> None:
        self.repo.git("checkout", "-q", "-b", REL_BRANCH)
        c1 = self.repo.commit("a.txt", "alpha\n", "feat: a (#101)")
        c2 = self.repo.commit("b.txt", "beta\n", "feat: b (#102)")

        self.repo.git("checkout", "-q", "main")
        self.repo.git("merge", "--squash", "-q", c2)
        self.repo.git("commit", "-q", "-m", "release: squash c1..c2 (#103)")
        main_head = self.repo.git("rev-parse", "HEAD")

        self.repo.git("checkout", "-q", REL_BRANCH)
        c3 = self.repo.commit("c.txt", "gamma\n", "feat: c (#104)")
        raw = [c1, c2, c3]

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            skipped = _find_tree_equivalent_squash_prefix_shas(str(self.repo.work), main_head, raw)

        self.assertEqual(skipped, {c1, c2})
        self.assertIn("matched_is_main_head=True", stderr_buf.getvalue())

    def test_picks_longest_rightmost_matching_prefix(self) -> None:
        self.repo.git("checkout", "-q", "-b", REL_BRANCH)
        c1 = self.repo.commit("f1.txt", "one\n", "feat: 1 (#201)")
        c2 = self.repo.commit("f2.txt", "two\n", "feat: 2 (#202)")

        self.repo.git("checkout", "-q", "main")
        self.repo.git("merge", "--squash", "-q", c2)
        self.repo.git("commit", "-q", "-m", "release: wave 1 (#203)")

        self.repo.git("checkout", "-q", REL_BRANCH)
        c3 = self.repo.commit("f3.txt", "three\n", "feat: 3 (#204)")
        c4 = self.repo.commit("f4.txt", "four\n", "feat: 4 (#205)")

        self.repo.git("checkout", "-q", "main")
        self.repo.git("merge", "--squash", "-q", c4)
        self.repo.git("commit", "-q", "-m", "release: wave 2 (#206)")
        main_head = self.repo.commit("main_only.txt", "m\n", "chore: main (#207)")

        self.repo.git("checkout", "-q", REL_BRANCH)
        c5 = self.repo.commit("f5.txt", "five\n", "feat: 5 (#208)")

        skipped = _find_tree_equivalent_squash_prefix_shas(
            str(self.repo.work), main_head, [c1, c2, c3, c4, c5],
        )
        self.assertEqual(skipped, {c1, c2, c3, c4})

    def test_one_byte_tree_difference_never_skips(self) -> None:
        self.repo.git("checkout", "-q", "-b", REL_BRANCH)
        c1 = self.repo.commit("payload.txt", "exact-bytes-A\n", "feat: 1 (#301)")
        c2 = self.repo.commit("payload.txt", "exact-bytes-B\n", "feat: 2 (#302)")

        self.repo.git("checkout", "-q", "main")
        # 1-byte difference: 'B' -> 'C'
        main_commit = self.repo.commit("payload.txt", "exact-bytes-C\n", "release: 1-byte different (#303)")
        self.assertNotEqual(
            self.repo.git("rev-parse", f"{c2}^{{tree}}"),
            self.repo.git("rev-parse", f"{main_commit}^{{tree}}"),
        )

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            skipped = _find_tree_equivalent_squash_prefix_shas(
                str(self.repo.work), main_commit, [c1, c2],
            )
            already = _find_already_replayed_shas(
                self.gh, str(self.repo.work), main_commit, c1,
                candidate_shas={c1, c2}, raw_commit_shas=[c1, c2],
            )

        self.assertEqual(skipped, set())
        self.assertEqual(already, set())
        self.assertNotIn("event=replay_skipped_tree_equivalent_prefix", stderr_buf.getvalue())

    def test_merge_base_equals_main_head_never_skips_empty_commit(self) -> None:
        self.repo.git("checkout", "-q", "-b", REL_BRANCH)
        self.repo.git("commit", "--allow-empty", "-q", "-m", "chore: empty attestor commit")
        empty_sha = self.repo.git("rev-parse", "HEAD")

        # Tree equals main HEAD, but main has no commits after merge-base -> must NOT skip.
        self.assertEqual(
            self.repo.git("rev-parse", f"{empty_sha}^{{tree}}"),
            self.repo.git("rev-parse", f"{self.repo.base}^{{tree}}"),
        )
        skipped = _find_tree_equivalent_squash_prefix_shas(
            str(self.repo.work), self.repo.base, [empty_sha],
        )
        self.assertEqual(skipped, set())

    def test_non_ancestor_commit_in_prefix_fails_closed(self) -> None:
        self.repo.git("checkout", "-q", "-b", "side-unmerged")
        unrelated = self.repo.commit("side.txt", "unmerged\n", "feat: side (#401)")

        self.repo.git("checkout", "-q", "-b", REL_BRANCH, "main")
        c1 = self.repo.commit("rel.txt", "rel\n", "feat: rel (#402)")

        self.repo.git("checkout", "-q", "main")
        self.repo.git("merge", "--squash", "-q", c1)
        self.repo.git("commit", "-q", "-m", "release: squash rel (#403)")
        main_head = self.repo.git("rev-parse", "HEAD")

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            skipped = _find_tree_equivalent_squash_prefix_shas(
                str(self.repo.work), main_head, [unrelated, c1],
            )
        self.assertEqual(skipped, set())
        self.assertIn("reason=prefix_not_contained_in_cutoff", stderr_buf.getvalue())

    def test_fallback_preserves_original_cherry_pick_detection_on_git_error(self) -> None:
        self.repo.git("checkout", "-q", "-b", REL_BRANCH)
        c1 = self.repo.commit("cp.txt", "cherry\n", "feat: cherry (#501)")
        c2 = self.repo.commit("other.txt", "other\n", "feat: other (#502)")

        self.repo.git("checkout", "-q", "main")
        self.repo.git("cherry-pick", "-x", c1)
        main_head = self.repo.git("rev-parse", "HEAD")

        # Even if tree-prefix lookup sees a malformed SHA in raw_commit_shas and fails closed,
        # _find_already_replayed_shas still falls back cleanly to original cherry-pick detection.
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            already = _find_already_replayed_shas(
                self.gh, str(self.repo.work), main_head, c1,
                candidate_shas={c1, c2}, raw_commit_shas=["not-a-sha", c1, c2],
            )
        self.assertEqual(already, {c1})
        self.assertIn("event=replay_tree_equivalent_prefix_fallback", stderr_buf.getvalue())

    def test_crisscross_multiple_merge_bases_fails_closed(self) -> None:
        # Construct a real Git criss-cross merge DAG with two best common ancestors (a1, b1):
        #   base -> a1 (main)
        #   base -> b1 (rel)
        #   main merges b1 -> m_cross (parents: a1, b1)
        #   rel  merges a1 -> r_cross (parents: b1, a1)
        # Both m_cross and r_cross share the exact same merged tree, and git merge-base --all
        # between main_head and r_cross returns BOTH a1 and b1. Must fail-closed with set().
        a1 = self.repo.commit("from_main.txt", "main-v1\n", "feat: main side (#601)")

        self.repo.git("checkout", "-q", "-b", REL_BRANCH, self.repo.base)
        b1 = self.repo.commit("from_rel.txt", "rel-v1\n", "feat: rel side (#602)")

        self.repo.git("checkout", "-q", "main")
        self.repo.git("merge", "--no-ff", "-q", "-m", "merge: rel into main (#603)", b1)
        m_cross = self.repo.git("rev-parse", "HEAD")

        self.repo.git("checkout", "-q", REL_BRANCH)
        self.repo.git("merge", "--no-ff", "-q", "-m", "merge: main into rel (#604)", a1)
        r_cross = self.repo.git("rev-parse", "HEAD")
        r_tail = self.repo.commit("rel_only.txt", "unpromoted\n", "feat: unpromoted tail (#605)")

        self.repo.git("checkout", "-q", "main")
        main_head = self.repo.commit("main_after.txt", "after\n", "chore: main advance (#606)")

        # Confirm genuine criss-cross DAG: two distinct merge-bases and identical cross trees.
        mbs = self.repo.git("merge-base", "--all", main_head, r_cross).splitlines()
        self.assertEqual(set(mbs), {a1, b1})
        self.assertEqual(
            self.repo.git("rev-parse", f"{r_cross}^{{tree}}"),
            self.repo.git("rev-parse", f"{m_cross}^{{tree}}"),
        )

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            skipped = _find_tree_equivalent_squash_prefix_shas(
                str(self.repo.work), main_head, [r_cross, r_tail],
            )
            already = _find_already_replayed_shas(
                self.gh, str(self.repo.work), main_head, r_cross,
                candidate_shas={r_cross, r_tail}, raw_commit_shas=[r_cross, r_tail],
            )

        self.assertEqual(skipped, set())
        self.assertEqual(already, set())
        log_output = stderr_buf.getvalue()
        self.assertIn("event=replay_tree_equivalent_prefix_fallback", log_output)
        self.assertIn("reason=multiple_merge_bases", log_output)
        self.assertNotIn("event=replay_skipped_tree_equivalent_prefix", log_output)

    def test_merge_base_not_on_main_first_parent_fails_closed(self) -> None:
        # Unique merge-base s1 lies on a side branch merged as second parent into main,
        # NOT on main's --first-parent chain. Even if a release commit matches main's tree,
        # prefix skip must fail closed.
        self.repo.git("checkout", "-q", "-b", "side-branch")
        s1 = self.repo.commit("side.txt", "side-v1\n", "feat: side (#611)")

        self.repo.git("checkout", "-q", "main")
        self.repo.commit("main_only.txt", "main-v1\n", "feat: main (#612)")
        self.repo.git("merge", "--no-ff", "-q", "-m", "merge: side into main (#613)", s1)
        main_head = self.repo.git("rev-parse", "HEAD")

        self.repo.git("checkout", "-q", "-b", REL_BRANCH, s1)
        r1 = self.repo.commit("main_only.txt", "main-v1\n", "feat: matches main tree (#614)")

        # Single merge-base is s1, and trees match, yet s1 is not on main's first-parent chain.
        self.assertEqual(self.repo.git("merge-base", "--all", main_head, r1).splitlines(), [s1])
        self.assertEqual(
            self.repo.git("rev-parse", f"{r1}^{{tree}}"),
            self.repo.git("rev-parse", f"{main_head}^{{tree}}"),
        )

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            skipped = _find_tree_equivalent_squash_prefix_shas(
                str(self.repo.work), main_head, [r1],
            )
        self.assertEqual(skipped, set())
        self.assertIn("reason=merge_base_not_on_first_parent", stderr_buf.getvalue())

    def test_empty_commit_and_full_revert_on_main_degenerate_tree_never_skips(self) -> None:
        # Subcase A: main advances only with an empty commit (tree == merge_base^{tree}),
        # and release also has an empty commit with the same tree. Must NOT skip.
        self.repo.git("checkout", "-q", "-b", REL_BRANCH)
        self.repo.git("commit", "--allow-empty", "-q", "-m", "chore: empty on release (#621)")
        rel_empty = self.repo.git("rev-parse", "HEAD")

        self.repo.git("checkout", "-q", "main")
        self.repo.git("commit", "--allow-empty", "-q", "-m", "chore: empty on main (#622)")
        main_empty = self.repo.git("rev-parse", "HEAD")

        self.assertEqual(
            self.repo.git("rev-parse", f"{rel_empty}^{{tree}}"),
            self.repo.git("rev-parse", f"{main_empty}^{{tree}}"),
        )
        self.assertEqual(
            self.repo.git("rev-parse", f"{main_empty}^{{tree}}"),
            self.repo.git("rev-parse", f"{self.repo.base}^{{tree}}"),
        )
        self.assertEqual(
            _find_tree_equivalent_squash_prefix_shas(str(self.repo.work), main_empty, [rel_empty]),
            set(),
        )

        # Subcase B: main commits a change then fully reverts back to merge_base^{tree},
        # while release commits a different change and reverts back to merge_base^{tree}.
        self.repo.commit("temp_main.txt", "temp\n", "feat: temp on main (#623)")
        self.repo.git("revert", "--no-edit", "HEAD")
        main_reverted = self.repo.git("rev-parse", "HEAD")
        self.assertEqual(
            self.repo.git("rev-parse", f"{main_reverted}^{{tree}}"),
            self.repo.git("rev-parse", f"{self.repo.base}^{{tree}}"),
        )

        self.repo.git("checkout", "-q", REL_BRANCH)
        r1 = self.repo.commit("temp_rel.txt", "rel-temp\n", "feat: temp on rel (#624)")
        self.repo.git("revert", "--no-edit", "HEAD")
        r2 = self.repo.git("rev-parse", "HEAD")
        self.assertEqual(
            self.repo.git("rev-parse", f"{r2}^{{tree}}"),
            self.repo.git("rev-parse", f"{main_reverted}^{{tree}}"),
        )
        self.assertEqual(
            _find_tree_equivalent_squash_prefix_shas(
                str(self.repo.work), main_reverted, [rel_empty, r1, r2],
            ),
            set(),
        )

    def test_patch_id_already_on_main_is_skipped_even_when_tree_differs(self) -> None:
        # main: add a main-only file, then apply the payload change release will carry.
        self.repo.commit("g.txt", "main-only\n", "feat: main only file (#701)")
        self.repo.commit("payload.txt", "base\nchanged\n", "feat: payload change on main (#702)")
        main_head = self.repo.git("rev-parse", "HEAD")

        # release: the exact same payload diff (same patch-id) but without g.txt -> tree differs.
        self.repo.git("checkout", "-q", "-b", REL_BRANCH, self.repo.base)
        same_diff = self.repo.commit("payload.txt", "base\nchanged\n", "feat: payload change on release (#703)")
        other = self.repo.commit("other.txt", "other\n", "feat: unrelated release commit (#704)")
        raw = [same_diff, other]
        self.assertNotEqual(
            self.repo.git("rev-parse", f"{same_diff}^{{tree}}"),
            self.repo.git("rev-parse", f"{main_head}^{{tree}}"),
        )

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            skipped = _find_tree_equivalent_squash_prefix_shas(str(self.repo.work), main_head, raw)
            already = _find_already_replayed_shas(
                self.gh, str(self.repo.work), main_head, same_diff,
                candidate_shas=set(raw), raw_commit_shas=raw,
            )

        self.assertEqual(skipped, set())
        self.assertEqual(already, {same_diff})
        log_output = stderr_buf.getvalue()
        self.assertIn("event=replay_skipped_patch_id_promoted", log_output)
        self.assertIn("skipped_count=1", log_output)

    def test_patch_id_lookback_env_bounded_override_and_fail_closed(self) -> None:
        import os
        from unittest import mock
        from scripts.ci._release_train_tree_prefix_skip import (
            DEFAULT_PATCH_ID_LOOKBACK,
            PATCH_ID_LOOKBACK_ENV_VAR,
            _resolve_patch_id_lookback,
        )

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(PATCH_ID_LOOKBACK_ENV_VAR, None)
            self.assertEqual(_resolve_patch_id_lookback(), DEFAULT_PATCH_ID_LOOKBACK)
        with mock.patch.dict(os.environ, {PATCH_ID_LOOKBACK_ENV_VAR: "50"}, clear=False):
            self.assertEqual(_resolve_patch_id_lookback(), 50)
        for bad in ("0", "-1", "2001", "abc"):
            with mock.patch.dict(os.environ, {PATCH_ID_LOOKBACK_ENV_VAR: bad}, clear=False):
                with self.assertRaises(ValueError):
                    _resolve_patch_id_lookback()


class TreeEquivalentSquashPrefixSkipFailClosedUnitTests(unittest.TestCase):
    def test_empty_queue_and_empty_main_return_empty_set(self) -> None:
        self.assertEqual(_find_tree_equivalent_squash_prefix_shas("/tmp", "a" * 40, []), set())
        self.assertEqual(_find_tree_equivalent_squash_prefix_shas("/tmp", "", ["a" * 40]), set())

    def test_non_git_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-non-git-") as non_git_dir:
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                skipped = _find_tree_equivalent_squash_prefix_shas(non_git_dir, "a" * 40, ["b" * 40])
            self.assertEqual(skipped, set())
            self.assertIn("event=replay_tree_equivalent_prefix_fallback", stderr_buf.getvalue())

    def test_abnormal_git_exit_codes_and_exceptions_fail_closed(self) -> None:
        main_sha = "1" * 40
        mb_sha = "2" * 40
        m_sha = "3" * 40
        x_sha = "4" * 40
        tree_sha = "5" * 40

        def _cp(rc: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(["git"], rc, stdout=stdout, stderr=stderr)

        # Case 1: git exits 128 on rev-parse
        self.assertEqual(
            _find_tree_equivalent_squash_prefix_shas(
                "/tmp", main_sha, [x_sha], run_git=lambda _args: _cp(128, stderr="fatal: bad object"),
            ),
            set(),
        )

        # Case 2: git raises TimeoutExpired
        def _raise_timeout(_args: Sequence[str]) -> Any:
            raise subprocess.TimeoutExpired(["git"], 60)

        self.assertEqual(
            _find_tree_equivalent_squash_prefix_shas("/tmp", main_sha, [x_sha], run_git=_raise_timeout),
            set(),
        )

        # Case 3: git raises OSError
        def _raise_oserror(_args: Sequence[str]) -> Any:
            raise OSError("git binary unavailable")

        self.assertEqual(
            _find_tree_equivalent_squash_prefix_shas("/tmp", main_sha, [x_sha], run_git=_raise_oserror),
            set(),
        )

        # Case 4: final merge-base --is-ancestor fails with exit code 2 -> must NOT skip
        mb_tree_sha = "6" * 40
        main_tree_sha = "7" * 40

        def _fail_on_ancestry(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
            cmd = list(args)
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3] == f"{main_sha}^{{commit}}":
                return _cp(0, stdout=main_sha + "\n")
            if cmd[:3] == ["merge-base", "--all", main_sha]:
                return _cp(0, stdout=mb_sha + "\n")
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3] == f"{mb_sha}^{{tree}}":
                return _cp(0, stdout=mb_tree_sha + "\n")
            if cmd[:1] == ["log"]:
                return _cp(0, stdout=f"{main_sha} {main_tree_sha} {m_sha}\n{m_sha} {tree_sha} {mb_sha}\n")
            if cmd[:1] == ["show"]:
                return _cp(0, stdout=f"{x_sha} {tree_sha}\n")
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3].endswith("^{tree}"):
                return _cp(0, stdout=tree_sha + "\n")
            if cmd[:2] == ["merge-base", "--is-ancestor"]:
                return _cp(2, stderr="fatal: corrupted object")
            return _cp(1)

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            skipped = _find_tree_equivalent_squash_prefix_shas(
                "/tmp", main_sha, [x_sha], run_git=_fail_on_ancestry,
            )
        self.assertEqual(skipped, set())
        self.assertIn("reason=main_ancestry_verification_failed", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
