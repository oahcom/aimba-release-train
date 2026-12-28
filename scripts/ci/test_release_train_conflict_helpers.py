"""Tests for UTF-8 byte-budgeted AI conflict-resolution prompts and per-file batching (Refs #537)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci.release_train_conflict_helpers import (
    CONFLICT_PROMPT_MAX_BYTES_ENV,
    ConflictContext,
    build_conflict_resolution_prompt,
    build_revert_conflict_resolution_prompt,
    default_ai_conflict_resolver,
    plan_conflict_prompt_batches,
    resolve_conflict_prompt_max_bytes,
)
from scripts.ci.release_train_prompt_budget import MAX_PROMPT_UTF8_BYTES, utf8_byte_len


class TestConflictPromptByteBudget(unittest.TestCase):
    def _ctx(self, files: dict[str, str], diff: str = "", branch: str = "release/2026-12-28") -> ConflictContext:
        return ConflictContext(
            repo="oahcom/AiMemoryBrainArchitecture",
            active_release_branch=branch,
            main_sha="a" * 40,
            release_sha="b" * 40,
            conflict_files=files,
            main_hotfix_diff=diff,
        )

    def test_multibyte_utf8_diff_is_trimmed_below_28000_bytes(self) -> None:
        huge_zh_diff = "冲突上下文测试行\n" * 2000
        self.assertLess(len(huge_zh_diff), 20_000)
        self.assertGreater(utf8_byte_len(huge_zh_diff), 28_000)
        ctx = self._ctx({"a.md": "<<<<<<< HEAD\n旧\n=======\n新\n>>>>>>> main\n"}, diff=huge_zh_diff, branch="release/target_sha-check")
        for builder, expected_hdr in (
            (build_conflict_resolution_prompt, "### Conflicted Files"),
            (build_revert_conflict_resolution_prompt, "### Conflicted files"),
        ):
            prompt = builder(ctx)
            self.assertLessEqual(utf8_byte_len(prompt), MAX_PROMPT_UTF8_BYTES)
            self.assertIn("TRUNCATED: conflict_diff", prompt)
            self.assertIn(expected_hdr, prompt)
            self.assertIn("<<<<<<< HEAD", prompt)

    def test_exact_diff_budget_zero_and_tiny_budget_boundaries(self) -> None:
        base_ctx = self._ctx({"a.txt": "x" * 100}, diff="")
        empty_len = utf8_byte_len(build_conflict_resolution_prompt(base_ctx))
        ctx_diff = self._ctx({"a.txt": "x" * 100}, diff="diff-line\n" * 20)
        # diff_budget == 0
        p0 = build_conflict_resolution_prompt(ctx_diff, max_bytes=empty_len)
        self.assertEqual(utf8_byte_len(p0), empty_len)
        # Tiny budget strictly smaller than "[TRUNCATED: conflict_diff]"
        p_tiny = build_conflict_resolution_prompt(ctx_diff, max_bytes=empty_len + 10)
        self.assertLessEqual(utf8_byte_len(p_tiny), empty_len + 10)
        # Exact 27,999B ceiling
        p_max = build_conflict_resolution_prompt(self._ctx({"a.txt": "x" * 100}, diff="y" * 29_000))
        self.assertLessEqual(utf8_byte_len(p_max), MAX_PROMPT_UTF8_BYTES)

    def test_multi_file_conflict_splits_reuses_prompt_and_merges_for_both_builders(self) -> None:
        files = {
            f"doc_{i}.md": f"<<<<<<< HEAD\n" + ("中" * 6000) + "\n=======\n新\n>>>>>>> main\n"
            for i in range(3)
        }
        ctx = self._ctx(files, diff="small diff\n")
        for builder in (build_conflict_resolution_prompt, build_revert_conflict_resolution_prompt):
            calls = [0]

            def _counting_builder(c: ConflictContext, *, max_bytes: int = MAX_PROMPT_UTF8_BYTES, _b=builder) -> str:
                calls[0] += 1
                return _b(c, max_bytes=max_bytes)

            batches = plan_conflict_prompt_batches(ctx, prompt_builder_fn=_counting_builder)
            self.assertEqual(len(batches), 3)
            # 1 full + 3 single + 2 trial = 6 calls (no redundant flush rebuild).
            self.assertEqual(calls[0], 6)
            for batch_files, prompt in batches:
                self.assertLessEqual(utf8_byte_len(prompt), MAX_PROMPT_UTF8_BYTES)
                self.assertTrue(batch_files)

            def _fake_run(cmd, **kw):
                prompt = kw["input"]
                self.assertEqual(kw.get("encoding"), "utf-8")
                self.assertLessEqual(utf8_byte_len(prompt), MAX_PROMPT_UTF8_BYTES)
                out_files = {name: f"resolved-{name}\n" for name in files if f"--- FILE: {name} ---" in prompt}
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"files": out_files}), "")

            with mock.patch("subprocess.run", side_effect=_fake_run):
                resolved = default_ai_conflict_resolver(ctx, eval_cmd="fake-eval", prompt_builder_fn=builder)
            self.assertEqual(set(resolved.keys()), set(files.keys()))

    def test_single_oversized_file_fails_closed_with_path_and_bytes(self) -> None:
        ctx = self._ctx({"huge.md": "中" * 12_000}, diff="d")
        with self.assertRaises(ValueError) as exc_info:
            plan_conflict_prompt_batches(ctx)
        self.assertIn("huge.md", str(exc_info.exception))
        self.assertIn("27999", str(exc_info.exception))

    def test_multi_batch_key_mismatch_partial_failure_and_shared_timeout(self) -> None:
        files = {f"f_{i}.md": "x" * 16_000 for i in range(2)}
        ctx = self._ctx(files, diff="")

        # Subset (missing key)
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["x"], 0, json.dumps({"files": {}}), "")):
            with self.assertRaises(ValueError) as exc_info:
                default_ai_conflict_resolver(ctx, eval_cmd="fake-eval")
        self.assertIn("expected", str(exc_info.exception))

        # Superset (extra unexpected key)
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["x"], 0, json.dumps({"files": {"f_0.md": "ok", "extra.md": "bad"}}), "")):
            with self.assertRaises(ValueError) as exc_info2:
                default_ai_conflict_resolver(ctx, eval_cmd="fake-eval")
        self.assertIn("extra.md", str(exc_info2.exception))

        # Partial failure on batch 2
        calls = [0]

        def _second_fails(cmd, **kw):
            calls[0] += 1
            if calls[0] == 1:
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"files": {"f_0.md": "ok"}}), "")
            return subprocess.CompletedProcess(cmd, 8, "", "boom")

        with mock.patch("subprocess.run", side_effect=_second_fails):
            with self.assertRaises(RuntimeError):
                default_ai_conflict_resolver(ctx, eval_cmd="fake-eval")

        # Shared total timeout across batches (must fail with TimeoutExpired before running batch 2).
        clock = [100.0]
        seen_timeouts: list[float] = []

        def _slow_first(cmd, **kw):
            seen_timeouts.append(kw["timeout"])
            clock[0] += 12.0  # Exceeds timeout_seconds=10
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"files": {"f_0.md": "ok"}}), "")

        with mock.patch("scripts.ci.release_train_conflict_helpers.time.monotonic", side_effect=lambda: clock[0]):
            with mock.patch("subprocess.run", side_effect=_slow_first):
                with self.assertRaises(subprocess.TimeoutExpired):
                    default_ai_conflict_resolver(ctx, eval_cmd="fake-eval", timeout_seconds=10)
        self.assertEqual(seen_timeouts, [10.0])

    def test_env_max_bytes_bounds_pos_only_and_e2e_env(self) -> None:
        self.assertEqual(resolve_conflict_prompt_max_bytes({}), MAX_PROMPT_UTF8_BYTES)
        self.assertEqual(resolve_conflict_prompt_max_bytes({CONFLICT_PROMPT_MAX_BYTES_ENV: "1024"}), 1024)
        self.assertEqual(resolve_conflict_prompt_max_bytes({CONFLICT_PROMPT_MAX_BYTES_ENV: str(MAX_PROMPT_UTF8_BYTES)}), MAX_PROMPT_UTF8_BYTES)
        for bad in ("1023", "28000", "abc"):
            with self.assertRaises(ValueError):
                resolve_conflict_prompt_max_bytes({CONFLICT_PROMPT_MAX_BYTES_ENV: bad})
        with self.assertRaises(ValueError):
            build_conflict_resolution_prompt(self._ctx({"a.txt": "x"}), max_bytes=28_000)

        # Positional-only max_bytes parameter must not be called as keyword arg.
        def _pos_only_builder(ctx: ConflictContext, max_bytes: int = 1000, /) -> str:
            return f"ok:{len(ctx.conflict_files)}"

        batches = plan_conflict_prompt_batches(self._ctx({"a.txt": "x"}), prompt_builder_fn=_pos_only_builder)
        self.assertEqual(len(batches), 1)

        # End-to-end env ceiling picked up by default_ai_conflict_resolver.
        ctx = self._ctx({"a.txt": "x" * 1500}, diff="")
        with mock.patch.dict(os.environ, {CONFLICT_PROMPT_MAX_BYTES_ENV: "1024"}, clear=False):
            with self.assertRaises(ValueError):
                default_ai_conflict_resolver(ctx, eval_cmd="fake-eval")

        with self.assertRaises(ValueError):
            default_ai_conflict_resolver(self._ctx({"a.txt": "x"}, diff=""), eval_cmd="fake-eval", prompt_builder_fn=lambda _c: "y" * 28_000)


if __name__ == "__main__":
    unittest.main()
