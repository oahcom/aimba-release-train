"""Regression tests for the 6-module <600L release_train split compatibility invariants."""
from __future__ import annotations

import ast
import inspect
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import release_train as rt

CI_DIR = Path(__file__).resolve().parent
SPLIT_FILES = (
    "release_train.py",
    "release_train_selection.py",
    "release_train_evidence.py",
    "release_train_github.py",
    "release_train_locking.py",
    "release_train_owner_gate.py",
)


class ReleaseTrainSplitCompatTest(unittest.TestCase):
    def test_all_six_modules_strictly_under_600_lines(self) -> None:
        for name in SPLIT_FILES:
            line_count = len((CI_DIR / name).read_text(encoding="utf-8").splitlines())
            self.assertLess(line_count, 600, f"{name} has {line_count} lines (must be < 600)")

    def test_six_modules_form_strict_acyclic_dag(self) -> None:
        mod_names = {Path(name).stem for name in SPLIT_FILES}
        edges = {m: set() for m in mod_names}
        for name in SPLIT_FILES:
            m = Path(name).stem
            tree = ast.parse((CI_DIR / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        base = alias.name.split(".")[-1]
                        if base in mod_names and base != m:
                            edges[m].add(base)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    base = node.module.split(".")[-1]
                    if base in mod_names and base != m:
                        edges[m].add(base)

        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(u: str) -> None:
            visiting.add(u)
            for v in edges[u]:
                self.assertNotIn(v, visiting, f"Cycle detected: {u} -> {v}")
                if v not in visited:
                    dfs(v)
            visiting.remove(u)
            visited.add(u)

        for mod in mod_names:
            if mod not in visited:
                dfs(mod)

    def test_singleton_guard_both_import_orders(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        out_pkg_first = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import scripts.ci.release_train as a; import release_train as b; "
                "assert a is b; print('OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertEqual(out_pkg_first, "OK")

        out_flat_first = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, 'scripts/ci'); "
                "import release_train as b; import scripts.ci.release_train as a; "
                "assert a is b; print('OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertEqual(out_flat_first, "OK")

    def test_singleton_guard_when_executed_as_main(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        out_main = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import runpy, sys; "
                "sys.argv = ['scripts/ci/release_train.py', '--help']; "
                "ns = None\n"
                "try:\n"
                "    runpy.run_path('scripts/ci/release_train.py', run_name='__main__')\n"
                "except SystemExit:\n"
                "    pass\n"
                "import release_train as flat\n"
                "import scripts.ci.release_train as pkg\n"
                "assert flat is pkg, (flat, pkg)\n"
                "assert sys.modules['release_train'] is sys.modules['scripts.ci.release_train']\n"
                "print('MAIN_SINGLETON_OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertIn("MAIN_SINGLETON_OK", out_main)

    def test_lazy_release_train_status_singleton(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        out = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys; import scripts.ci.release_train as rt; "
                "assert 'release_train_status' not in sys.modules; "
                "s1 = rt.release_train_status; "
                "import release_train_status as s2; "
                "assert s1 is s2 and s1 is sys.modules['release_train_status']; "
                "print('OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertEqual(out, "OK")

    def test_facade_monkeypatches_propagate_to_locking_and_diagnostics(self) -> None:
        fake_gh = mock.Mock()
        fake_gh.tag_exists.return_value = False
        fake_gh.branch_exists.return_value = True
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake_gh) as gh_cls,
            mock.patch.object(rt, "load_required_checks", return_value=("chk",)) as load_chk,
            mock.patch.object(rt, "daily_release_branches", return_value=("release/2026-12-08", "release/2026-12-09")),
            mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
            mock.patch.object(rt, "should_keep_release_branch_locked", return_value=True) as keep_locked,
        ):
            res = rt.ensure_branch_locks("oahcom/test", lock_file=None, sync_active_branches=False)
        self.assertEqual(res["status"], "reconciled")
        gh_cls.assert_called_once_with("oahcom/test", dry_run=False)
        load_chk.assert_called_once()
        self.assertEqual(keep_locked.call_count, 2)

        diag_gh = mock.Mock()
        diag_gh.list_open_prs_for_diagnostics.return_value = []
        with (
            mock.patch.object(rt, "diagnose_superseded_integrations", return_value={"status": "ok"}) as d_sup,
            mock.patch.object(rt, "diagnose_nonstandard_pr_bases", return_value={"status": "ok"}) as d_non,
        ):
            diag = rt._emit_integration_diagnostics(diag_gh, [], "release/2026-12-08")
        self.assertEqual(diag["superseded_integrations"]["status"], "ok")
        d_sup.assert_called_once()
        d_non.assert_called_once()

    def test_run_release_train_signature_preserved(self) -> None:
        sig = inspect.signature(rt.run_release_train)
        self.assertEqual(
            list(sig.parameters.keys()),
            [
                "repo",
                "dry_run",
                "lock_file",
                "timeout_per_pr",
                "batch_size",
                "require_review_evidence",
                "chatgpt_eval_cmd",
                "approval_issue",
                "session_db",
                "status_file",
            ],
        )
        self.assertEqual(sig.parameters["lock_file"].default, rt.DEFAULT_LOCK_FILE)
        self.assertEqual(sig.parameters["session_db"].default, rt.DEFAULT_SESSION_DB)


if __name__ == "__main__":
    unittest.main()
