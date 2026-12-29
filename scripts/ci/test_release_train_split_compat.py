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
    "pr_owner_gate.py",
)
# pr_owner_gate.py is capped at < 800 lines in test_release_train_cc_split.py.
UNDER_600_SPLIT_FILES = (
    "release_train.py",
    "release_train_selection.py",
    "release_train_evidence.py",
    "release_train_github.py",
    "release_train_locking.py",
)


class ReleaseTrainSplitCompatTest(unittest.TestCase):
    def test_five_split_modules_strictly_under_600_lines(self) -> None:
        for name in UNDER_600_SPLIT_FILES:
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
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        base = node.module.split(".")[-1]
                        if base in mod_names and base != m:
                            edges[m].add(base)
                    for alias in node.names:
                        base = alias.name.split(".")[-1]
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

    def test_wave1a_three_module_strict_acyclic_dag_and_line_budgets(self) -> None:
        wave1a = (
            "publish_review_evidence.py",
            "release_train_evidence.py",
            "release_train_receipt_ledger.py",
        )
        foundation = (
            "_release_train_http_deadline.py",
            "release_train_common.py",
        )
        tracked = wave1a + foundation
        counts = {name: len((CI_DIR / name).read_text(encoding="utf-8").splitlines()) for name in wave1a}
        self.assertLess(counts["release_train_evidence.py"], 600, "release_train_evidence.py must be < 600 lines")
        self.assertLessEqual(counts["publish_review_evidence.py"], 350, "publish_review_evidence.py must be <= 350 lines")
        self.assertLess(counts["release_train_receipt_ledger.py"], 1000, "release_train_receipt_ledger.py must be < 1000 lines")
        self.assertLessEqual(sum(counts.values()), 1950, f"3-module total {sum(counts.values())} exceeds 1950")

        wave1a_stems = {Path(n).stem for n in wave1a}
        stems = {Path(n).stem for n in tracked}
        edges: dict[str, set[str]] = {s: set() for s in stems}
        dynamic_edges: dict[str, set[str]] = {s: set() for s in stems}
        def _const_strings(node: ast.AST) -> list[str]:
            return [sub.value for sub in ast.walk(node) if isinstance(sub, ast.Constant) and isinstance(sub.value, str)]
        for name in tracked:
            src = Path(name).stem
            tree = ast.parse((CI_DIR / name).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        dst = alias.name.split(".")[-1]
                        if dst in stems and dst != src:
                            edges[src].add(dst)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        dst = node.module.split(".")[-1]
                        if dst in stems and dst != src:
                            edges[src].add(dst)
                    for alias in node.names:
                        dst = alias.name.split(".")[-1]
                        if dst in stems and dst != src:
                            edges[src].add(dst)
                elif isinstance(node, ast.Call):
                    fn = node.func
                    is_dyn = (
                        (isinstance(fn, ast.Name) and fn.id == "__import__")
                        or (isinstance(fn, ast.Attribute) and fn.attr == "import_module")
                    )
                    if is_dyn:
                        for text in _const_strings(node):
                            for cand in stems:
                                if cand != src and cand in text:
                                    dynamic_edges[src].add(cand)
                                    edges[src].add(cand)

        # Strict unidirectional DAG: publish_review_evidence -> release_train_evidence -> release_train_receipt_ledger
        # -> {_release_train_http_deadline, release_train_common}
        upper_from_ledger = {"publish_review_evidence", "release_train_evidence"}
        self.assertEqual(
            edges["release_train_receipt_ledger"] & upper_from_ledger,
            set(),
            f"Reverse edge from ledger: {edges}",
        )
        self.assertEqual(
            dynamic_edges["release_train_receipt_ledger"] & upper_from_ledger,
            set(),
            f"Dynamic reverse import from ledger: {dynamic_edges}",
        )
        self.assertFalse(
            "publish_review_evidence" in (edges["release_train_evidence"] | dynamic_edges["release_train_evidence"]),
            f"Reverse edge from evidence to publish: edges={edges}, dynamic_edges={dynamic_edges}",
        )
        for base_mod in ("_release_train_http_deadline", "release_train_common"):
            self.assertEqual(
                edges[base_mod] & wave1a_stems,
                set(),
                f"Reverse edge from {base_mod} to Wave 1A upper modules: {edges}",
            )
            self.assertEqual(
                dynamic_edges[base_mod] & wave1a_stems,
                set(),
                f"Dynamic reverse import from {base_mod} to Wave 1A upper modules: {dynamic_edges}",
            )

        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(u: str) -> None:
            visiting.add(u)
            for v in sorted(edges[u] | dynamic_edges[u]):
                self.assertNotIn(v, visiting, f"Cycle detected in Wave 1A + foundation DAG: {u} -> {v}")
                if v not in visited:
                    dfs(v)
            visiting.remove(u)
            visited.add(u)

        for mod in stems:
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
                "min_commits",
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

    def test_classify_retry_outcome_import_works_under_direct_script_and_package_modes(self):
        """Direct `python3 scripts/ci/release_train.py` (sys.path[0] == scripts/ci) must not fail with ModuleNotFoundError."""
        import os

        ci_dir = str(Path(__file__).resolve().parent)
        repo_root = str(Path(__file__).resolve().parents[2])

        # 1. Direct script mode: sys.path[0] is scripts/ci and repo root is absent from sys.path.
        direct_script = (
            "import json, sys, unittest.mock as mock\n"
            f"ci_dir = {ci_dir!r}\n"
            f"repo_root = {repo_root!r}\n"
            "sys.path[:] = [ci_dir] + [p for p in sys.path if p not in (repo_root, '', '.')]\n"
            "import release_train as rt\n"
            "fn = rt._load_classify_retry_outcome()\n"
            "rc_pkg = fn(status='blocked', promoted=False, error_type='CIQueueTimeoutError', blocking_reason='timeout')\n"
            "assert rc_pkg[0] == 'blocked_transient' and rc_pkg[2] == 'ci_timeout', rc_pkg\n"
            "for exc_cls, err_name in [\n"
            "    (rt.CIQueueTimeoutError, 'CIQueueTimeoutError'),\n"
            "    (rt.IntegrationAuditBlockedError, 'IntegrationAuditBlockedError'),\n"
            "    (rt.RateLimitExceededError, 'RateLimitExceededError'),\n"
            "]:\n"
            "    exc = exc_cls([], message='boom') if err_name == 'IntegrationAuditBlockedError' else (\n"
            "        exc_cls('rate limited', wait_seconds=120) if err_name == 'RateLimitExceededError' else exc_cls('ci timeout')\n"
            "    )\n"
            "    with mock.patch.object(rt, 'check_github_rate_limit_budget'), \\\n"
            "         mock.patch.object(rt, 'run_release_train', side_effect=exc):\n"
            "        code = rt.main(['--repo', 'oahcom/test', '--dry-run'])\n"
            "    assert code == rt.BLOCKED_EXIT_CODE, (err_name, code)\n"
            "print(json.dumps({'ok': True}))\n"
        )
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, "-c", direct_script],
            cwd=ci_dir,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}")
        self.assertIn('"ok": true', proc.stdout)

        # 2. Package import mode: scripts.ci.release_train
        import scripts.ci.release_train as pkg_rt

        pkg_fn = pkg_rt._load_classify_retry_outcome()
        retry_class, retry_after, blocker_kind = pkg_fn(
            status="blocked",
            promoted=False,
            error_type="CIQueueTimeoutError",
            blocking_reason="timeout",
        )
        self.assertEqual(retry_class, "blocked_transient")
        self.assertEqual(blocker_kind, "ci_timeout")
        self.assertGreater(retry_after, 0)


if __name__ == "__main__":
    unittest.main()
