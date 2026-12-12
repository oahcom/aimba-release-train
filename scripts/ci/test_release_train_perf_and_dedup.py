"""Deterministic unit tests for Track C: P1-1 N+1 tail-scan deduplication and helper unification."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import chatgpt_eval_dispatch as disp
import release_approval as ra
import release_train_common as rtc
import release_train_integration as rti
import release_train_integration_evidence as rtie
import release_train_selection as rts
import release_train_status as status_mod


class TestIntegrationLookupCacheFailClosed(unittest.TestCase):
    def test_exceptions_are_never_cached_and_payloads_are_deepcopied(self) -> None:
        cache = rtc.IntegrationLookupCache()
        calls = 0

        def flaky_fetcher(pr_num: int) -> Dict[str, Any]:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("transient github 502")
            return {"number": pr_num, "comments": [{"body": "hello"}]}

        with self.assertRaisesRegex(RuntimeError, "502"):
            cache.get_pr_metadata(42, flaky_fetcher)
        first = cache.get_pr_metadata(42, flaky_fetcher)
        first["comments"].append({"body": "mutated"})
        second = cache.get_pr_metadata(42, flaky_fetcher)
        self.assertEqual(calls, 2)
        self.assertEqual(second["comments"], [{"body": "hello"}])


class TestHelperDeduplication(unittest.TestCase):
    def test_shared_comment_extractors_match_all_callers(self) -> None:
        self.assertIs(rtie._comment_body, rtc.extract_comment_body)
        self.assertEqual(rtc.extract_comment_body("plain"), "plain")
        self.assertEqual(rtc.extract_comment_body({"body": "from-dict"}), "from-dict")
        self.assertEqual(rtc.extract_comment_body({"body": None}), "")
        self.assertEqual(rtc.extract_comment_body(123), "")

        pr = {"comments": [{"body": "a"}, "b", {"body": None}]}
        self.assertEqual(rtc.extract_pr_comment_bodies(pr), ["a", "b", ""])
        self.assertEqual(rtc.extract_pr_comment_bodies({}), [])

    def test_shared_outcome_unknown_retries_preserves_caller_contracts(self) -> None:
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": ""}), 2)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": "4"}), 4)
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES": ""}, clear=True):
            with self.assertRaisesRegex(ValueError, "AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES"):
                ra._resolve_outcome_unknown_retries(None)
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES": "3"}, clear=True):
            self.assertEqual(ra._resolve_outcome_unknown_retries(None), 3)

    def test_no_duplicate_helper_defs_remain_in_scripts_ci(self) -> None:
        ci_dir = Path(__file__).resolve().parent
        comment_body_defs: List[str] = []
        for py in sorted(ci_dir.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "_comment_body":
                    comment_body_defs.append(py.name)
        self.assertEqual(comment_body_defs, [])
        status_tree = ast.parse((ci_dir / "release_train_status.py").read_text(encoding="utf-8"))
        status_fns = {n.name for n in ast.walk(status_tree) if isinstance(n, ast.FunctionDef)}
        self.assertNotIn("_comments", status_fns)


if __name__ == "__main__":
    unittest.main()
