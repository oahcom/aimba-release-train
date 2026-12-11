"""Regression tests for main-absorbed orphan historical branch filtering in Phase 2 carryover."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr
from datetime import date, datetime
from typing import Any, Dict, Tuple

from scripts.ci.release_train_phase2 import (
    MAX_ABSORPTION_CHECK_COMMITS,
    MAX_ABSORPTION_CHECK_FILES,
    _is_branch_content_absorbed_in_main,
    resolve_target_release_branch,
)
from scripts.ci.release_train_selection import CST

SHA_A, SHA_B, SHA_C, SHA_D, SHA_MAIN = "a" * 40, "b" * 40, "c" * 40, "d" * 40, "f" * 40
B06, B08, B10 = "release/2026-12-06", "release/2026-12-08", "release/2026-12-10"
FC_RE = r"Fail-Closed: multiple unpromoted historical release branches"


def _b(sha: str, mode: str = "100644") -> Tuple[str, str, str]:
    return ("blob", mode, sha)


def _h(idx: int) -> str:
    return f"{idx:040x}"


def _f(name: str, status: str = "modified", sha: str = SHA_A, **kw: Any) -> Dict[str, Any]:
    return {"filename": name, "status": status, "sha": sha, **kw}


def _build_trees(files: Dict[str, Tuple[str, str, str]], *, seed: int) -> Tuple[str, Dict[str, Dict[str, Any]]]:
    """Build non-recursive Git tree payloads from {rel_path: (type, mode, sha)}."""
    root: Dict[str, Any] = {}
    for rel, spec in files.items():
        cur = root
        parts = rel.split("/")
        for p in parts[:-1]:
            cur = cur.setdefault(p, {})
        cur[parts[-1]] = spec
    trees: Dict[str, Dict[str, Any]] = {}
    counter = [seed]

    def _emit(node: Dict[str, Any]) -> str:
        entries = []
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                entries.append({"path": name, "type": "tree", "mode": "040000", "sha": _emit(val)})
            else:
                etype, emode, esha = val
                entries.append({"path": name, "type": etype, "mode": emode, "sha": esha})
        counter[0] += 1
        tsha = _h(counter[0])
        trees[tsha] = {"sha": tsha, "tree": entries, "truncated": False}
        return tsha

    return _emit(root), trees


def _cmp(
    files: list[Dict[str, Any]],
    *,
    main_tree: str,
    head_tree: str,
    ahead: int = 1,
    mb_tree: str | None = None,
    **extra: Any,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "ahead_by": ahead,
        "total_commits": ahead,
        "base_commit": {"sha": SHA_MAIN, "commit": {"tree": {"sha": main_tree}}},
        "commits": [{"commit": {"tree": {"sha": head_tree}}} for _ in range(ahead)],
        "files": files,
    }
    if mb_tree is not None:
        payload["merge_base_commit"] = {"commit": {"tree": {"sha": mb_tree}}}
    payload.update(extra)
    return payload


class _FakeGH:
    def __init__(
        self,
        *,
        branches: set[str],
        compares: Dict[tuple[str, str], Dict[str, Any]],
        trees: Dict[str, Any],
        repo: str = "oahcom/AiMemoryBrainArchitecture",
    ) -> None:
        self.repo = repo
        self._branches = branches
        self._compares = compares
        self._trees = trees

    def branch_exists(self, branch: str) -> bool:
        return branch in self._branches

    def compare_branches(self, base: str, head: str) -> Dict[str, Any]:
        return self._compares[(base, head)]

    def _run_with_transient_retry(self, args: list[str], **_kwargs: Any) -> str:
        endpoint = args[-1]
        prefix = f"repos/{self.repo}/git/trees/"
        if not endpoint.startswith(prefix):
            raise RuntimeError(f"Unexpected endpoint: {endpoint}")
        tsha = endpoint[len(prefix) :]
        if tsha not in self._trees:
            raise RuntimeError("gh: Not Found (HTTP 404)")
        val = self._trees[tsha]
        if isinstance(val, Exception):
            raise val
        return val if isinstance(val, str) else json.dumps(val)


def _merge(*maps: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for m in maps:
        out.update(m)
    return out


def _pair_gh(f06: list[Dict[str, Any]], f10: list[Dict[str, Any]], mt: str, t06: str, t10: str, trees: Dict[str, Any], ahead10: int = 2) -> _FakeGH:
    return _FakeGH(
        branches={B06, B10},
        compares={
            ("main", B06): _cmp(f06, main_tree=mt, head_tree=t06),
            ("main", B10): _cmp(f10, main_tree=mt, head_tree=t10, ahead=ahead10),
            (B10, B06): {"ahead_by": 1},
        },
        trees=trees,
    )


class TestPhase2CarryoverOrphanAbsorption(unittest.TestCase):
    def setUp(self) -> None:
        self.midnight_now = datetime(2026, 12, 11, 0, 53, tzinfo=CST)

    def test_absorbed_orphan_branch_is_skipped_and_selects_active_carryover(self) -> None:
        """Reproduces 2026-12-11 00:53 CST: absorbed release/2026-12-06 skipped, release/2026-12-10 selected."""
        mt_sha, mt = _build_trees(
            {"crates/core/lib.rs": _b(SHA_A), "docs/new.sh": _b(SHA_B, "100755"),
             "docs/renamed_new.md": _b(SHA_D), "crates/app/main.rs": _b(SHA_A)},
            seed=100,
        )
        b06_sha, t06 = _build_trees(
            {"crates/core/lib.rs": _b(SHA_A), "docs/new.sh": _b(SHA_B, "100755"), "docs/renamed_new.md": _b(SHA_D)},
            seed=200,
        )
        b10_sha, t10 = _build_trees({"crates/app/main.rs": _b(SHA_C)}, seed=300)
        gh = _pair_gh(
            [
                _f("crates/core/lib.rs", "modified", SHA_A),
                _f("docs/new.sh", "added", SHA_B),
                _f("docs/old.md", "removed", SHA_C),
                _f("docs/renamed_new.md", "renamed", SHA_D, previous_filename="docs/renamed_old.md"),
            ],
            [_f("crates/app/main.rs", "modified", SHA_C)],
            mt_sha, b06_sha, b10_sha, _merge(mt, t06, t10), ahead10=58,
        )
        buf = io.StringIO()
        with redirect_stderr(buf):
            sel = resolve_target_release_branch(gh, now=self.midnight_now)
        self.assertEqual(sel.today_branch, B10)
        self.assertEqual(sel.next_branch, "release/2026-12-11")
        self.assertEqual(sel.target_date, date(2026, 12, 10))
        self.assertEqual(sel.selection_status, "carryover_selected")
        self.assertEqual(sel.carryover_from, B10)
        self.assertIn(f"carryover_orphan_absorbed: skipping {B06}", buf.getvalue())
        self.assertIn(f"carryover_branch_retained: keeping {B10}", buf.getvalue())

    def test_file_mode_mismatch_fails_closed(self) -> None:
        """Identical blob SHA with differing Git file mode (100755 vs 100644) must Fail-Closed."""
        mt_sha, mt = _build_trees({"run.sh": _b(SHA_A), "b.py": _b(SHA_C)}, seed=400)
        b06_sha, t06 = _build_trees({"run.sh": _b(SHA_A, "100755")}, seed=450)
        b10_sha, t10 = _build_trees({"b.py": _b(SHA_B)}, seed=480)
        gh = _pair_gh([_f("run.sh", "modified", SHA_A)], [_f("b.py", "modified", SHA_B)], mt_sha, b06_sha, b10_sha, _merge(mt, t06, t10))
        ok, reason = _is_branch_content_absorbed_in_main(gh, B06, gh._compares[("main", B06)])
        self.assertFalse(ok)
        self.assertIn("file_or_mode_mismatch", reason)
        with self.assertRaisesRegex(RuntimeError, FC_RE):
            resolve_target_release_branch(gh, now=self.midnight_now)

    def test_genuinely_unmerged_or_removed_renamed_still_present_fails_closed(self) -> None:
        mt_sha, mt = _build_trees(
            {"a.py": _b(SHA_C), "obsolete.txt": _b(SHA_A), "old.txt": _b(SHA_A), "new.txt": _b(SHA_A), "active.txt": _b(SHA_D)},
            seed=500,
        )
        b06_sha, t06 = _build_trees({"a.py": _b(SHA_A), "new.txt": _b(SHA_A)}, seed=550)
        b10_sha, t10 = _build_trees({"active.txt": _b(SHA_B)}, seed=580)
        trees = _merge(mt, t06, t10)
        for case_files in (
            [_f("a.py", "modified", SHA_A)],
            [_f("obsolete.txt", "removed", SHA_A)],
            [_f("new.txt", "renamed", SHA_A, previous_filename="old.txt")],
        ):
            gh = _pair_gh(case_files, [_f("active.txt", "modified", SHA_B)], mt_sha, b06_sha, b10_sha, trees)
            with self.subTest(case=case_files[0]["status"]):
                with self.assertRaisesRegex(RuntimeError, FC_RE):
                    resolve_target_release_branch(gh, now=self.midnight_now)

    def test_api_error_truncated_tree_or_non_regular_file_fails_closed(self) -> None:
        b06_sha, t06 = _build_trees({"a.py": _b(SHA_A)}, seed=600)
        b10_sha, t10 = _build_trees({"b.py": _b(SHA_B)}, seed=620)
        bad_root = _h(650)
        for label, bad_tree in (
            ("http503", RuntimeError("HTTP 503 Service Unavailable")),
            ("unexpected", ValueError("transport error")),
            ("bad_json", "not-valid-json"),
            ("truncated", {"sha": bad_root, "truncated": True, "tree": [{"path": "a.py", "type": "blob", "mode": "100644", "sha": SHA_A}]}),
            ("symlink", {"sha": bad_root, "truncated": False, "tree": [{"path": "a.py", "type": "blob", "mode": "120000", "sha": SHA_A}]}),
            ("submodule", {"sha": bad_root, "truncated": False, "tree": [{"path": "a.py", "type": "commit", "mode": "160000", "sha": SHA_A}]}),
            ("dir_leaf", {"sha": bad_root, "truncated": False, "tree": [{"path": "a.py", "type": "tree", "mode": "040000", "sha": SHA_A}]}),
        ):
            gh = _pair_gh([_f("a.py")], [_f("b.py", sha=SHA_B)], bad_root, b06_sha, b10_sha, _merge(t06, t10, {bad_root: bad_tree}))
            with self.subTest(case=label):
                with self.assertRaisesRegex(RuntimeError, FC_RE):
                    resolve_target_release_branch(gh, now=self.midnight_now)

    def test_zero_diff_orphan_and_fail_closed_guardrails(self) -> None:
        mt_sha, mt = _build_trees({"a.py": _b(SHA_A)}, seed=700)
        gh = _FakeGH(branches=set(), compares={}, trees=mt)

        ok, reason = _is_branch_content_absorbed_in_main(gh, B06, _cmp([], main_tree=mt_sha, head_tree=mt_sha, mb_tree=mt_sha))
        self.assertTrue(ok)
        self.assertEqual(reason, "zero_diff_tree_equal")

        for flag in ("too_large", "truncated"):
            ok, reason = _is_branch_content_absorbed_in_main(gh, B06, _cmp([_f("a.py")], main_tree=mt_sha, head_tree=mt_sha, **{flag: True}))
            self.assertFalse(ok)
            self.assertEqual(reason, "compare_payload_truncated")

        ok, reason = _is_branch_content_absorbed_in_main(gh, B06, _cmp([], main_tree=mt_sha, head_tree=mt_sha))
        self.assertFalse(ok)
        self.assertEqual(reason, "empty_files_unverifiable")

        base = _cmp([_f("a.py")], main_tree=mt_sha, head_tree=mt_sha)
        for bad in ({"base_commit": None}, {"base_commit": {"sha": SHA_MAIN}}, {"total_commits": None}, {"commits": []}):
            self.assertFalse(_is_branch_content_absorbed_in_main(gh, B06, {**base, **bad})[0])

        ok, reason = _is_branch_content_absorbed_in_main(
            gh, B06, _cmp([_f("a.py", "renamed", SHA_A, previous_filename="a.py")], main_tree=mt_sha, head_tree=mt_sha),
        )
        self.assertFalse(ok)
        self.assertIn("malformed_self_rename", reason)

        self.assertFalse(_is_branch_content_absorbed_in_main(gh, B06, _cmp([], main_tree=mt_sha, head_tree=mt_sha, ahead=MAX_ABSORPTION_CHECK_COMMITS + 1))[0])
        too_many = [_f(f"f{i}.py") for i in range(MAX_ABSORPTION_CHECK_FILES + 1)]
        ok, reason = _is_branch_content_absorbed_in_main(gh, B06, _cmp(too_many, main_tree=mt_sha, head_tree=mt_sha))
        self.assertFalse(ok)
        self.assertIn("changed_files_exceed_limit", reason)

        for status in ("changed", "copied"):
            ok, reason = _is_branch_content_absorbed_in_main(gh, B06, _cmp([_f("a.py", status)], main_tree=mt_sha, head_tree=mt_sha))
            self.assertFalse(ok)
            self.assertIn("unsupported_file_status", reason)

        for bad_path in ("../escape.py", "/abs.py", "dir//a.py"):
            self.assertFalse(_is_branch_content_absorbed_in_main(gh, B06, _cmp([_f(bad_path)], main_tree=mt_sha, head_tree=mt_sha))[0])

    def test_single_and_both_absorbed_orphans_return_branch_missing(self) -> None:
        mt_sha, mt = _build_trees({"a.py": _b(SHA_A), "b.py": _b(SHA_B)}, seed=800)
        b06_sha, t06 = _build_trees({"a.py": _b(SHA_A)}, seed=820)
        b08_sha, t08 = _build_trees({"b.py": _b(SHA_B)}, seed=840)
        trees = _merge(mt, t06, t08)

        gh_single = _FakeGH(branches={B06}, compares={("main", B06): _cmp([_f("a.py")], main_tree=mt_sha, head_tree=b06_sha)}, trees=trees)
        sel_single = resolve_target_release_branch(gh_single, now=self.midnight_now)
        self.assertEqual(sel_single.selection_status, "branch_missing")
        self.assertEqual(sel_single.today_branch, "release/2026-12-11")
        self.assertFalse(sel_single.today_branch_exists)

        gh_both = _FakeGH(
            branches={B06, B08},
            compares={
                ("main", B06): _cmp([_f("a.py")], main_tree=mt_sha, head_tree=b06_sha),
                ("main", B08): _cmp([_f("b.py", sha=SHA_B)], main_tree=mt_sha, head_tree=b08_sha),
                (B08, B06): {"ahead_by": 1},
            },
            trees=trees,
        )
        self.assertEqual(resolve_target_release_branch(gh_both, now=self.midnight_now).selection_status, "branch_missing")

    def test_empty_files_diverged_main_fails_closed_and_equal_main_passes(self) -> None:
        """P1-1: len(files)==0 must Fail-Closed when main diverged from merge_base/head tree."""
        mt_sha, mt = _build_trees({"a.py": _b(SHA_A), "main_only.py": _b(SHA_B)}, seed=900)
        b06_sha, t06 = _build_trees({"a.py": _b(SHA_A)}, seed=920)
        b10_sha, t10 = _build_trees({"a.py": _b(SHA_C)}, seed=940)
        trees = _merge(mt, t06, t10)

        # Negative: main diverged (main_tree != head_tree) even though mb_tree == head_tree.
        diverged_cmp = _cmp([], main_tree=mt_sha, head_tree=b06_sha, mb_tree=b06_sha)
        gh_div = _FakeGH(
            branches={B06, B10},
            compares={
                ("main", B06): diverged_cmp,
                ("main", B10): _cmp([_f("a.py", "modified", SHA_C)], main_tree=mt_sha, head_tree=b10_sha),
                (B10, B06): {"ahead_by": 1},
            },
            trees=trees,
        )
        ok, reason = _is_branch_content_absorbed_in_main(gh_div, B06, diverged_cmp)
        self.assertFalse(ok)
        self.assertEqual(reason, "empty_files_unverifiable")
        with self.assertRaisesRegex(RuntimeError, FC_RE):
            resolve_target_release_branch(gh_div, now=self.midnight_now)

        # Negative: main_tree == head_tree but mb_tree != head_tree must also Fail-Closed.
        ok_mb, reason_mb = _is_branch_content_absorbed_in_main(
            gh_div, B06, _cmp([], main_tree=mt_sha, head_tree=mt_sha, mb_tree=b06_sha),
        )
        self.assertFalse(ok_mb)
        self.assertEqual(reason_mb, "empty_files_unverifiable")

        # Positive: main_tree == head_tree == mb_tree skips zero-diff branch and selects B10.
        gh_eq = _FakeGH(
            branches={B06, B10},
            compares={
                ("main", B06): _cmp([], main_tree=mt_sha, head_tree=mt_sha, mb_tree=mt_sha),
                ("main", B10): _cmp([_f("a.py", "modified", SHA_C)], main_tree=mt_sha, head_tree=b10_sha),
                (B10, B06): {"ahead_by": 1},
            },
            trees=trees,
        )
        sel = resolve_target_release_branch(gh_eq, now=self.midnight_now)
        self.assertEqual(sel.today_branch, B10)
        self.assertEqual(sel.selection_status, "carryover_selected")

    def test_removed_and_renamed_old_path_checked_in_branch_head_tree(self) -> None:
        """P1-2: removed/renamed old paths must also be missing in branch HEAD tree."""
        mt_sha, mt = _build_trees({"docs/new.md": _b(SHA_D), "active.txt": _b(SHA_A)}, seed=1000)
        b10_sha, t10 = _build_trees({"active.txt": _b(SHA_B)}, seed=1020)

        # Negative 1: removed path missing in main, but still present in branch HEAD.
        b06_rem_sha, t06_rem = _build_trees({"docs/old.md": _b(SHA_C)}, seed=1040)
        gh_rem = _pair_gh(
            [_f("docs/old.md", "removed", SHA_C)],
            [_f("active.txt", "modified", SHA_B)],
            mt_sha, b06_rem_sha, b10_sha, _merge(mt, t06_rem, t10),
        )
        ok, reason = _is_branch_content_absorbed_in_main(gh_rem, B06, gh_rem._compares[("main", B06)])
        self.assertFalse(ok)
        self.assertIn("removed_branch_file_still_present_or_unverifiable", reason)
        with self.assertRaisesRegex(RuntimeError, FC_RE):
            resolve_target_release_branch(gh_rem, now=self.midnight_now)

        # Negative 2: renamed previous_filename missing in main, but still present in branch HEAD.
        b06_ren_sha, t06_ren = _build_trees(
            {"docs/old.md": _b(SHA_D), "docs/new.md": _b(SHA_D)}, seed=1060,
        )
        gh_ren = _pair_gh(
            [_f("docs/new.md", "renamed", SHA_D, previous_filename="docs/old.md")],
            [_f("active.txt", "modified", SHA_B)],
            mt_sha, b06_ren_sha, b10_sha, _merge(mt, t06_ren, t10),
        )
        ok, reason = _is_branch_content_absorbed_in_main(gh_ren, B06, gh_ren._compares[("main", B06)])
        self.assertFalse(ok)
        self.assertIn("renamed_branch_source_still_present_or_unverifiable", reason)
        with self.assertRaisesRegex(RuntimeError, FC_RE):
            resolve_target_release_branch(gh_ren, now=self.midnight_now)

        # Positive: both removed and renamed old paths are missing in both branch HEAD and main.
        b06_ok_sha, t06_ok = _build_trees({"docs/new.md": _b(SHA_D)}, seed=1080)
        gh_ok = _pair_gh(
            [
                _f("docs/gone.md", "removed", SHA_C),
                _f("docs/new.md", "renamed", SHA_D, previous_filename="docs/old.md"),
            ],
            [_f("active.txt", "modified", SHA_B)],
            mt_sha, b06_ok_sha, b10_sha, _merge(mt, t06_ok, t10),
        )
        ok, reason = _is_branch_content_absorbed_in_main(gh_ok, B06, gh_ok._compares[("main", B06)])
        self.assertTrue(ok)
        self.assertEqual(reason, "all_2_files_identical_in_main")


if __name__ == "__main__":
    unittest.main()
