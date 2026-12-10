"""Regression tests for main-absorbed orphan historical branch filtering in Phase 2 carryover."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr
from datetime import date, datetime
from typing import Any, Callable, Dict, Optional

from scripts.ci.release_train_phase2 import (
    MAX_ABSORPTION_CHECK_COMMITS,
    MAX_ABSORPTION_CHECK_FILES,
    _is_branch_content_absorbed_in_main,
    resolve_target_release_branch,
)
from scripts.ci.release_train_selection import CST

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
SHA_D = "d" * 40
SHA_TREE = "e" * 40
SHA_MAIN = "f" * 40
BASE_MAIN = {"sha": SHA_MAIN}


def _cmp(files: list[Dict[str, Any]], ahead: int = 1, **extra: Any) -> Dict[str, Any]:
    return {"ahead_by": ahead, "total_commits": ahead, "base_commit": BASE_MAIN, "files": files, **extra}


class _FakeGH:
    def __init__(
        self,
        *,
        branches: set[str],
        compares: Dict[tuple[str, str], Dict[str, Any]],
        main_contents: Dict[str, Any],
        repo: str = "oahcom/AiMemoryBrainArchitecture",
        expected_ref: str = SHA_MAIN,
        run_hook: Optional[Callable[[list[str]], str]] = None,
    ) -> None:
        self.repo = repo
        self._branches = branches
        self._compares = compares
        self._main_contents = main_contents
        self._expected_ref = expected_ref
        self._run_hook = run_hook
        self.api_calls: list[str] = []

    def branch_exists(self, branch: str) -> bool:
        return branch in self._branches

    def compare_branches(self, base: str, head: str) -> Dict[str, Any]:
        return self._compares[(base, head)]

    def _run_with_transient_retry(self, args: list[str], **_kwargs: Any) -> str:
        endpoint = args[-1]
        self.api_calls.append(endpoint)
        if self._run_hook is not None:
            return self._run_hook(args)
        prefix = f"repos/{self.repo}/contents/"
        suffix = f"?ref={self._expected_ref}"
        if not (endpoint.startswith(prefix) and endpoint.endswith(suffix)):
            raise RuntimeError(f"Unexpected endpoint: {endpoint}")
        rel_path = endpoint[len(prefix) : -len(suffix)]
        if rel_path not in self._main_contents:
            raise RuntimeError("gh: Not Found (HTTP 404)")
        val = self._main_contents[rel_path]
        if isinstance(val, Exception):
            raise val
        return val if isinstance(val, str) else json.dumps(val)


class TestPhase2CarryoverOrphanAbsorption(unittest.TestCase):
    def setUp(self) -> None:
        self.midnight_now = datetime(2026, 12, 11, 0, 53, tzinfo=CST)

    def test_absorbed_orphan_branch_is_skipped_and_selects_active_carryover(self) -> None:
        """Reproduces 2026-12-11 00:53 CST: absorbed release/2026-12-06 skipped, release/2026-12-10 selected."""
        gh = _FakeGH(
            branches={"release/2026-12-06", "release/2026-12-10"},
            compares={
                ("main", "release/2026-12-06"): {
                    "ahead_by": 1,
                    "total_commits": 1,
                    "base_commit": BASE_MAIN,
                    "files": [
                        {"filename": "crates/core/lib.rs", "status": "modified", "sha": SHA_A},
                        {"filename": "docs/new.md", "status": "added", "sha": SHA_B},
                        {"filename": "docs/old.md", "status": "removed", "sha": SHA_C},
                        {
                            "filename": "docs/renamed_new.md",
                            "previous_filename": "docs/renamed_old.md",
                            "status": "renamed",
                            "sha": SHA_D,
                        },
                    ],
                },
                ("main", "release/2026-12-10"): {
                    "ahead_by": 58,
                    "total_commits": 58,
                    "base_commit": BASE_MAIN,
                    "files": [{"filename": "crates/app/main.rs", "status": "modified", "sha": SHA_C}],
                },
                ("release/2026-12-10", "release/2026-12-06"): {"ahead_by": 1},
            },
            main_contents={
                "crates/core/lib.rs": {"type": "file", "sha": SHA_A},
                "docs/new.md": {"type": "file", "sha": SHA_B},
                "docs/renamed_new.md": {"type": "file", "sha": SHA_D},
                "crates/app/main.rs": {"type": "file", "sha": SHA_A},  # differs from SHA_C
            },
        )
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            sel = resolve_target_release_branch(gh, now=self.midnight_now)
        self.assertEqual(sel.today_branch, "release/2026-12-10")
        self.assertEqual(sel.next_branch, "release/2026-12-11")
        self.assertEqual(sel.target_date, date(2026, 12, 10))
        self.assertEqual(sel.selection_status, "carryover_selected")
        self.assertEqual(sel.carryover_from, "release/2026-12-10")
        diag = stderr_buf.getvalue()
        self.assertIn("carryover_orphan_absorbed: skipping release/2026-12-06", diag)
        self.assertIn("carryover_branch_retained: keeping release/2026-12-10", diag)
        self.assertTrue(gh.api_calls)
        self.assertTrue(all(call.endswith(f"?ref={SHA_MAIN}") for call in gh.api_calls))

    def test_genuinely_unmerged_historical_branch_still_fails_closed(self) -> None:
        """Any unabsorbed diff on the older branch must still trigger Fail-Closed."""
        gh = _FakeGH(
            branches={"release/2026-12-06", "release/2026-12-10"},
            compares={
                ("main", "release/2026-12-06"): {
                    "ahead_by": 1,
                    "total_commits": 1,
                    "base_commit": BASE_MAIN,
                    "files": [{"filename": "crates/core/lib.rs", "status": "modified", "sha": SHA_A}],
                },
                ("main", "release/2026-12-10"): {
                    "ahead_by": 10,
                    "total_commits": 10,
                    "base_commit": BASE_MAIN,
                    "files": [{"filename": "crates/app/main.rs", "status": "modified", "sha": SHA_B}],
                },
                ("release/2026-12-10", "release/2026-12-06"): {"ahead_by": 1},
            },
            main_contents={
                "crates/core/lib.rs": {"type": "file", "sha": SHA_C},  # NOT equal to SHA_A
                "crates/app/main.rs": {"type": "file", "sha": SHA_D},
            },
        )
        with self.assertRaisesRegex(
            RuntimeError,
            r"Fail-Closed: multiple unpromoted historical release branches.*release/2026-12-06.*--release-date 2026-12-06",
        ):
            resolve_target_release_branch(gh, now=self.midnight_now)

    def test_removed_or_renamed_source_still_present_in_main_fails_closed(self) -> None:
        gh_removed = _FakeGH(
            branches={"release/2026-12-06", "release/2026-12-10"},
            compares={
                ("main", "release/2026-12-06"): _cmp([{"filename": "obsolete.txt", "status": "removed", "sha": SHA_A}]),
                ("main", "release/2026-12-10"): _cmp([{"filename": "active.txt", "status": "modified", "sha": SHA_B}], ahead=2),
                ("release/2026-12-10", "release/2026-12-06"): {"ahead_by": 1},
            },
            main_contents={
                "obsolete.txt": {"type": "file", "sha": SHA_A},  # still exists on main!
                "active.txt": {"type": "file", "sha": SHA_C},
            },
        )
        with self.assertRaisesRegex(RuntimeError, r"Fail-Closed: multiple unpromoted historical release branches"):
            resolve_target_release_branch(gh_removed, now=self.midnight_now)

        gh_renamed = _FakeGH(
            branches={"release/2026-12-06", "release/2026-12-10"},
            compares={
                ("main", "release/2026-12-06"): {
                    "ahead_by": 1, "total_commits": 1, "base_commit": BASE_MAIN,
                    "files": [
                        {
                            "filename": "new.txt",
                            "previous_filename": "old.txt",
                            "status": "renamed",
                            "sha": SHA_A,
                        }
                    ],
                },
                ("main", "release/2026-12-10"): _cmp([{"filename": "active.txt", "status": "modified", "sha": SHA_B}], ahead=2),
                ("release/2026-12-10", "release/2026-12-06"): {"ahead_by": 1},
            },
            main_contents={
                "old.txt": {"type": "file", "sha": SHA_A},  # old path still exists on main!
                "new.txt": {"type": "file", "sha": SHA_A},
                "active.txt": {"type": "file", "sha": SHA_C},
            },
        )
        with self.assertRaisesRegex(RuntimeError, r"Fail-Closed: multiple unpromoted historical release branches"):
            resolve_target_release_branch(gh_renamed, now=self.midnight_now)

    def test_api_error_or_malformed_payload_fails_closed(self) -> None:
        """Any non-404 API error, non-file entry, or malformed JSON must Fail-Closed."""
        for bad_val in (
            RuntimeError("HTTP 503 Service Unavailable"),
            ValueError("unexpected transport failure"),
            "not-valid-json",
            [{"type": "file", "sha": SHA_A}],  # directory listing
            {"type": "submodule", "sha": SHA_A},
            {"type": "file", "sha": "short-sha"},
        ):
            gh = _FakeGH(
                branches={"release/2026-12-06", "release/2026-12-10"},
                compares={
                    ("main", "release/2026-12-06"): _cmp([{"filename": "a.py", "status": "modified", "sha": SHA_A}]),
                    ("main", "release/2026-12-10"): _cmp([{"filename": "b.py", "status": "modified", "sha": SHA_B}], ahead=3),
                    ("release/2026-12-10", "release/2026-12-06"): {"ahead_by": 1},
                },
                main_contents={"a.py": bad_val, "b.py": {"type": "file", "sha": SHA_C}},
            )
            with self.subTest(bad_val=repr(bad_val)):
                with self.assertRaisesRegex(RuntimeError, r"Fail-Closed: multiple unpromoted historical release branches"):
                    resolve_target_release_branch(gh, now=self.midnight_now)

    def test_zero_diff_orphan_and_fail_closed_guardrails(self) -> None:
        gh = _FakeGH(branches=set(), compares={}, main_contents={"a.py": {"type": "file", "sha": SHA_A}})

        # Zero-diff branch with verified equal tree SHAs -> absorbed
        ok, reason = _is_branch_content_absorbed_in_main(
            gh,
            "release/2026-12-06",
            {
                "ahead_by": 1,
                "total_commits": 1,
                "base_commit": BASE_MAIN,
                "files": [],
                "merge_base_commit": {"commit": {"tree": {"sha": SHA_TREE}}},
                "commits": [{"commit": {"tree": {"sha": SHA_TREE}}}],
            },
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "zero_diff_tree_equal")

        # Truncated / too_large compare payload -> Fail-Closed even if listed files match
        for flag in ("too_large", "truncated"):
            ok, reason = _is_branch_content_absorbed_in_main(
                gh, "release/2026-12-06",
                _cmp([{"filename": "a.py", "status": "modified", "sha": SHA_A}], **{flag: True}),
            )
            self.assertFalse(ok)
            self.assertEqual(reason, "compare_payload_truncated")

        # Empty files without verifiable tree equality -> Fail-Closed
        ok, reason = _is_branch_content_absorbed_in_main(
            gh, "release/2026-12-06", _cmp([])
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "empty_files_unverifiable")

        # Missing or invalid base_commit.sha -> Fail-Closed (no mutable ?ref=main fallback)
        for bad_base in (None, {}, {"sha": None}, {"sha": "main"}, {"sha": "short"}):
            ok, reason = _is_branch_content_absorbed_in_main(
                gh,
                "release/2026-12-06",
                {
                    "ahead_by": 1,
                    "total_commits": 1,
                    "base_commit": bad_base,
                    "files": [{"filename": "a.py", "status": "modified", "sha": SHA_A}],
                },
            )
            self.assertFalse(ok)
            self.assertEqual(reason, "invalid_main_base_commit_sha")

        # Missing or None total_commits (even with matching file SHA) -> Fail-Closed
        for bad_cmp in (
            {"ahead_by": 1, "base_commit": BASE_MAIN, "files": [{"filename": "a.py", "status": "modified", "sha": SHA_A}]},
            {"ahead_by": 1, "total_commits": None, "base_commit": BASE_MAIN, "files": [{"filename": "a.py", "status": "modified", "sha": SHA_A}]},
        ):
            ok, reason = _is_branch_content_absorbed_in_main(gh, "release/2026-12-06", bad_cmp)
            self.assertFalse(ok)
            self.assertIn("total_commits_mismatch", reason)

        # Self-rename (previous_filename == filename) -> Fail-Closed
        ok, reason = _is_branch_content_absorbed_in_main(
            gh, "release/2026-12-06",
            _cmp([{"filename": "a.py", "previous_filename": "a.py", "status": "renamed", "sha": SHA_A}]),
        )
        self.assertFalse(ok)
        self.assertIn("malformed_self_rename", reason)

        # Exceeding commit / file bounds -> Fail-Closed
        ok, _ = _is_branch_content_absorbed_in_main(
            gh, "release/2026-12-06", _cmp([], ahead=MAX_ABSORPTION_CHECK_COMMITS + 1)
        )
        self.assertFalse(ok)
        too_many_files = [
            {"filename": f"f{i}.py", "status": "modified", "sha": SHA_A}
            for i in range(MAX_ABSORPTION_CHECK_FILES + 1)
        ]
        ok, reason = _is_branch_content_absorbed_in_main(
            gh, "release/2026-12-06", _cmp(too_many_files)
        )
        self.assertFalse(ok)
        self.assertIn("changed_files_exceed_limit", reason)

        # Unsupported status ('changed' / 'copied') and invalid path -> Fail-Closed
        for status in ("changed", "copied"):
            ok, reason = _is_branch_content_absorbed_in_main(
                gh,
                "release/2026-12-06",
                _cmp([{"filename": "a.py", "status": status, "sha": SHA_A}]),
            )
            self.assertFalse(ok)
            self.assertIn("unsupported_file_status", reason)

        ok, _ = _is_branch_content_absorbed_in_main(
            gh,
            "release/2026-12-06",
            _cmp([{"filename": "../escape.py", "status": "modified", "sha": SHA_A}]),
        )
        self.assertFalse(ok)

    def test_both_historical_branches_absorbed_returns_branch_missing(self) -> None:
        gh = _FakeGH(
            branches={"release/2026-12-06", "release/2026-12-08"},
            compares={
                ("main", "release/2026-12-06"): _cmp([{"filename": "a.py", "status": "modified", "sha": SHA_A}]),
                ("main", "release/2026-12-08"): _cmp([{"filename": "b.py", "status": "modified", "sha": SHA_B}]),
                ("release/2026-12-08", "release/2026-12-06"): {"ahead_by": 1},
            },
            main_contents={
                "a.py": {"type": "file", "sha": SHA_A},
                "b.py": {"type": "file", "sha": SHA_B},
            },
        )
        sel = resolve_target_release_branch(gh, now=self.midnight_now)
        self.assertEqual(sel.selection_status, "branch_missing")
        self.assertEqual(sel.today_branch, "release/2026-12-11")
        self.assertFalse(sel.today_branch_exists)


    def test_single_absorbed_orphan_branch_is_skipped(self) -> None:
        """Single absorbed orphan branch must be skipped (not selected as carryover)."""
        gh = _FakeGH(
            branches={"release/2026-12-06"},
            compares={
                ("main", "release/2026-12-06"): _cmp([{"filename": "a.py", "status": "modified", "sha": SHA_A}]),
            },
            main_contents={"a.py": {"type": "file", "sha": SHA_A}},
        )
        sel = resolve_target_release_branch(gh, now=self.midnight_now)
        self.assertEqual(sel.selection_status, "branch_missing")
        self.assertEqual(sel.today_branch, "release/2026-12-11")
        self.assertFalse(sel.today_branch_exists)


if __name__ == "__main__":
    unittest.main()
