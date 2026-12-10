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
    "release_train_orchestration.py",
)
AST_GATE_FILES = SPLIT_FILES + (
    "chatgpt_eval_dispatch.py",
    "release_train_integration_evidence.py",
    "release_train_integration.py",
    "release_train_integration_diagnostics.py",
    "release_train_reply_resolver.py",
    "release_approval.py",
    "release_approval_parser.py",
    "release_train_phase2.py",
    "release_approval_roster.py",
    "release_train_status.py",
    "release_train_boarding.py",
    "release_train_check_runs.py",
    "release_train_drift_gate.py",
    "release_train_forward_fix.py",
    "release_train_owner_dispatch.py",
    "release_train_owner_rejection.py",
    "release_train_pr_gate.py",
    "release_train_promotion_entry.py",
    "release_train_promotion_isolation.py",
    "release_train_promotion_split.py",
    "gh_transient_retry.py",
    "gh_rate_limit.py",
    "gh_rest_helpers.py",
)


class ReleaseTrainSplitCompatTest(unittest.TestCase):
    def test_all_production_modules_strictly_under_600_lines(self) -> None:
        for name in AST_GATE_FILES:
            line_count = len((CI_DIR / name).read_text(encoding="utf-8").splitlines())
            self.assertLess(line_count, 600, f"{name} has {line_count} lines (must be < 600)")

    def test_all_production_modules_form_strict_acyclic_dag(self) -> None:
        mod_names = {Path(name).stem for name in AST_GATE_FILES}
        edges = {m: set() for m in mod_names}

        def _walk_top_level(node: ast.AST):
            stack = list(ast.iter_child_nodes(node))
            while stack:
                cur = stack.pop()
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                yield cur
                stack.extend(ast.iter_child_nodes(cur))

        for name in AST_GATE_FILES:
            m = Path(name).stem
            tree = ast.parse((CI_DIR / name).read_text(encoding="utf-8"))
            for node in _walk_top_level(tree):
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
        fake_gh.list_release_branches.return_value = []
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
                "release_date",
                "max_commits",
            ],
        )
        self.assertEqual(sig.parameters["lock_file"].default, rt.DEFAULT_LOCK_FILE)
        self.assertEqual(sig.parameters["session_db"].default, rt.DEFAULT_SESSION_DB)

    def test_facade_audit_replay_passes_rate_limit_query_fn_and_penetrates_monkeypatch(self) -> None:
        import tempfile

        fake_gh = mock.Mock()
        fake_gh.branch_exists.return_value = True
        fake_gh.list_ready_prs.return_value = []
        fake_gh.list_open_prs_for_diagnostics.return_value = []
        fake_gh._run.side_effect = lambda args, **_kw: (
            "a" * 40
            if args[:2] == ["git", "rev-parse"]
            else "b" * 40 + "\n"
            if args[:2] == ["git", "rev-list"]
            else "feat: test commit\n"
            if args[:2] == ["git", "show"]
            else '{"resources": {"core": {"remaining": 5000}}}'
        )

        captured: dict[str, object] = {}

        def fake_resolve(repo: str, sha: str, run_fn: object, **kwargs: object) -> int:
            captured["repo"] = repo
            captured["sha"] = sha
            captured["run_fn"] = run_fn
            captured["rate_limit_query_fn"] = kwargs.get("rate_limit_query_fn")
            return 999

        def fake_audit(commits, get_meta, verify_pr, **kwargs):
            resolve_fn = kwargs["resolve_pr_number"]
            captured["resolved_number"] = resolve_fn("b" * 40)
            return [], []

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "sessions.db"
            db_path.write_bytes(b"")
            lock_path = Path(tmpdir) / "release-train.lock"
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake_gh),
                mock.patch.object(rt, "daily_release_branches", return_value=("release/2026-12-08", "release/2026-12-09")),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "load_required_checks", return_value=("chk",)),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "fetch_release_branch", return_value=None),
                mock.patch.object(rt, "audit_integrated_commits", side_effect=fake_audit),
                mock.patch.object(rt, "initialize_staging_branch", return_value=("a" * 40, [], [])),
                mock.patch.object(rt, "eject_replay_failures", return_value=None),
                mock.patch.object(rt, "run_staging_integration_batches", return_value=("a" * 40, [])),
                mock.patch.object(
                    rt,
                    "run_owner_approval_gate",
                    return_value=("a" * 40, [], None, [], [], "A"),
                ),
                mock.patch.object(rt, "resolve_pr_number_by_commit_sha", side_effect=fake_resolve) as resolve_mock,
            ):
                rt.run_release_train(
                    "oahcom/test",
                    dry_run=False,
                    lock_file=str(lock_path),
                    session_db=str(db_path),
                )

        resolve_mock.assert_called_once()
        self.assertEqual(captured["resolved_number"], 999)
        self.assertEqual(captured["repo"], "oahcom/test")
        self.assertEqual(captured["sha"], "b" * 40)
        self.assertTrue(callable(captured["rate_limit_query_fn"]))

    def test_gh_transient_retry_singleton_when_github_imported_before_facade(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        out_pkg = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys; "
                "import scripts.ci.release_train_github; "
                "import scripts.ci.release_train; "
                "assert sys.modules['scripts.ci.gh_transient_retry'] is sys.modules['gh_transient_retry']; "
                "print('OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertEqual(out_pkg, "OK")

        out_flat = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, 'scripts/ci'); "
                "import release_train_github; "
                "import scripts.ci.release_train; "
                "assert sys.modules['scripts.ci.gh_transient_retry'] is sys.modules['gh_transient_retry']; "
                "print('OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertEqual(out_flat, "OK")

    def test_gh_transient_retry_direct_import_singleton_both_orders(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        out_flat_first = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, 'scripts/ci'); "
                "import gh_transient_retry as flat; "
                "import scripts.ci.gh_transient_retry as pkg; "
                "assert flat is pkg; "
                "assert 'release_train' not in sys.modules and 'scripts.ci.release_train' not in sys.modules; "
                "print('OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertEqual(out_flat_first, "OK")

        out_pkg_first = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, 'scripts/ci'); "
                "import scripts.ci.gh_transient_retry as pkg; "
                "import gh_transient_retry as flat; "
                "assert pkg is flat; "
                "assert 'release_train' not in sys.modules and 'scripts.ci.release_train' not in sys.modules; "
                "print('OK')",
            ],
            cwd=repo_root,
            text=True,
        ).strip()
        self.assertEqual(out_pkg_first, "OK")

    def test_gh_transient_retry_flat_import_without_repo_root_then_package_import(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        out = subprocess.check_output(
            [
                sys.executable,
                "-c",
                "import sys; "
                f"repo_root = {repo_root!r}; "
                "sys.path = [p for p in sys.path if p != repo_root]; "
                "import gh_transient_retry as flat; "
                "assert 'scripts.ci.gh_transient_retry' not in sys.modules; "
                "sys.path.insert(0, repo_root); "
                "import scripts.ci.gh_transient_retry as pkg; "
                "assert pkg is flat; "
                "assert sys.modules['scripts.ci.gh_transient_retry'] is sys.modules['gh_transient_retry']; "
                "print('OK')",
            ],
            cwd=str(CI_DIR),
            text=True,
        ).strip()
        self.assertEqual(out, "OK")

    def test_monkeypatch_facade_run_with_transient_retry_penetrates_github_cli(self) -> None:
        gh = rt.GitHubCLI("oahcom/test")
        seen_calls: list[dict[str, object]] = []

        def fake_retry(fn, **kwargs):
            seen_calls.append(kwargs)
            return fn()

        with (
            mock.patch.object(rt, "run_with_transient_retry", side_effect=fake_retry) as retry_mock,
            mock.patch.object(gh, "_run", return_value="ok-output") as run_mock,
        ):
            out = gh._run_with_transient_retry(["gh", "api", "user"], attempts=4)

        self.assertEqual(out, "ok-output")
        retry_mock.assert_called_once()
        run_mock.assert_called_once_with(["gh", "api", "user"])
        self.assertEqual(seen_calls[0]["attempts"], 4)


    def test_facade_monkeypatches_propagate_lock_and_checkpoint_helpers(self) -> None:
        import fcntl
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            fd = rt._open_lock_file(lock_path)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with (
                    mock.patch.object(rt, "_read_lock_hold_age", return_value=25.0) as age_mock,
                    mock.patch.object(rt, "MAX_LOCK_HOLD_SECONDS", 10),
                ):
                    with self.assertRaisesRegex(RuntimeError, r"held for 25s \(> 10s\)"):
                        rt.ensure_branch_locks("oahcom/test", lock_file=str(lock_path))
                age_mock.assert_called_once()
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

            fake_gh = mock.Mock()
            fake_gh.tag_exists.return_value = False
            fake_gh.branch_exists.return_value = False
            fake_gh.list_release_branches.return_value = []
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake_gh),
                mock.patch.object(rt, "load_required_checks", return_value=("chk",)),
                mock.patch.object(rt, "_open_lock_file", wraps=rt._open_lock_file) as open_mock,
                mock.patch.object(rt, "_load_tx_checkpoint", return_value={"dummy": 1}) as load_cp,
                mock.patch.object(rt, "_validate_checkpoint_for_watchdog", return_value="release/2026-12-07") as val_cp,
            ):
                rt.ensure_branch_locks("oahcom/test", lock_file=str(lock_path))
            open_mock.assert_called_once()
            load_cp.assert_called_once()
            val_cp.assert_called_once_with({"dummy": 1}, "oahcom/test")

            fake_rec_gh = mock.Mock()
            fake_rec_gh.branch_exists.return_value = False
            fake_rec_gh.list_ready_prs.return_value = []
            pending = {
                "repo": "oahcom/test",
                "target_sha": "a" * 40,
                "main_before": "b" * 40,
                "today_branch": "release/2026-12-07",
                "next_branch": "release/2026-12-08",
                "tag_base": "v2026.12.07",
            }
            seen_cbs = {}

            def _fake_phase2(_gh, _rdir, _tx, _lp, _req, write_cb, clear_cb, _retarget):
                seen_cbs["write"] = write_cb
                seen_cbs["clear"] = clear_cb
                return "v2026.12.07"

            w_sentinel = mock.Mock()
            c_sentinel = mock.Mock()
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake_rec_gh),
                mock.patch.object(rt, "load_required_checks", return_value=("chk",)),
                mock.patch.object(rt, "_load_tx_checkpoint", return_value=pending),
                mock.patch.object(rt, "run_phase2_promotion", side_effect=_fake_phase2),
                mock.patch.object(rt, "_write_tx_checkpoint", w_sentinel),
                mock.patch.object(rt, "_clear_tx_checkpoint", c_sentinel),
            ):
                out = rt.run_release_train(
                    "oahcom/test",
                    dry_run=False,
                    lock_file=str(lock_path),
                    require_review_evidence=False,
                    session_db=None,
                )
            self.assertEqual(out["mode"], "recovered_phase2")
            self.assertIs(seen_cbs["write"], w_sentinel)
            self.assertIs(seen_cbs["clear"], c_sentinel)


    def test_all_production_modules_satisfy_line_cc_and_depth_gate(self) -> None:
        actual_prod = {
            p.name
            for p in CI_DIR.glob("*.py")
            if not p.name.startswith("test_") and p.name != "__init__.py"
        }
        self.assertEqual(
            set(AST_GATE_FILES),
            actual_prod,
            "AST_GATE_FILES must cover 100% of non-test production modules in scripts/ci/",
        )
        def _walk_own_body(node: ast.AST):
            stack = list(ast.iter_child_nodes(node))
            while stack:
                cur = stack.pop()
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                yield cur
                stack.extend(ast.iter_child_nodes(cur))

        def _calc_cc(node: ast.AST) -> int:
            cc = 1
            for sub in _walk_own_body(node):
                if isinstance(sub, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)):
                    cc += 1
                elif isinstance(sub, ast.BoolOp):
                    cc += len(sub.values) - 1
                elif isinstance(sub, ast.comprehension):
                    cc += 1 + len(sub.ifs)
            return cc

        def _max_depth(node: ast.AST, depth: int = 0) -> int:
            best = depth
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                inc = 1 if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)) else 0
                best = max(best, _max_depth(child, depth + inc))
            return best

        violations: list[str] = []
        for name in AST_GATE_FILES:
            src = (CI_DIR / name).read_text(encoding="utf-8")
            line_count = len(src.splitlines())
            self.assertLess(line_count, 600, f"{name} has {line_count} lines (must be < 600)")
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cc = _calc_cc(node)
                    dp = _max_depth(node)
                    if cc > 20 or dp > 3:
                        violations.append(f"{name}:{node.name} CC={cc} depth={dp}")
        self.assertEqual(violations, [], f"AST complexity gate violations: {violations}")

    def test_all_production_modules_cold_package_import(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        failures: list[str] = []
        for name in AST_GATE_FILES:
            mod_name = f"scripts.ci.{Path(name).stem}"
            proc = subprocess.run(
                [sys.executable, "-c", f"import {mod_name}"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                failures.append(f"{mod_name}: rc={proc.returncode} {proc.stderr.strip()}")
        self.assertEqual(failures, [], f"Cold package import failures: {failures}")

    def test_stage4_modules_singleton_guard_both_import_orders(self) -> None:
        repo_root = str(CI_DIR.parent.parent)
        ci_dir = str(CI_DIR)
        modules = (
            "chatgpt_eval_dispatch",
            "gh_transient_retry",
            "gh_rate_limit",
            "gh_rest_helpers",
            "release_approval",
            "release_approval_parser",
            "release_train_integration",
            "release_train_integration_diagnostics",
            "release_train_reply_resolver",
            "release_train_owner_dispatch",
            "release_train_owner_rejection",
            "release_train_pr_gate",
            "release_train_promotion_entry",
            "release_train_promotion_isolation",
            "release_train_promotion_split",
        )
        failures: list[str] = []
        for mod in modules:
            for order, stmt in (
                ("pkg-first", f"import scripts.ci.{mod} as a; import {mod} as b; assert a is b"),
                ("flat-first", f"import {mod} as a; import scripts.ci.{mod} as b; assert a is b"),
            ):
                proc = subprocess.run(
                    [sys.executable, "-c", f"import sys; sys.path.insert(0, {ci_dir!r}); {stmt}"],
                    cwd=repo_root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    failures.append(f"{mod} ({order}): rc={proc.returncode} {proc.stderr.strip()}")
        self.assertEqual(failures, [], f"Singleton guard failures: {failures}")


if __name__ == "__main__":
    unittest.main()
