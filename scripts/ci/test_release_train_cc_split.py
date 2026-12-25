"""Regression tests for repo-level Net-Zero SLOC/complexity ratchet and CC degradation."""
from __future__ import annotations

import ast
import builtins
import io
import json
import subprocess
import symtable
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from typing import Any, List, Sequence, Tuple

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import pr_owner_gate as owner_gate
import release_train_promotion_isolation as promo_iso
import release_train_promotion_split as promo_split

_CONTROL_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)


def _calc_cc(node: ast.AST) -> int:
    cc = 1
    for n in ast.walk(node):
        if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            cc += 1
        elif isinstance(n, ast.BoolOp):
            cc += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            cc += 1 + len(n.ifs)
    return cc


def _calc_depth(node: ast.AST, current: int = 0) -> int:
    best = current
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        inc = 1 if isinstance(child, _CONTROL_NODES) else 0
        best = max(best, _calc_depth(child, current + inc))
    return best


def _iter_scoped_functions(node: ast.AST, scope: Tuple[str, ...] = ()) -> List[Tuple[str, ast.AST]]:
    found: List[Tuple[str, ast.AST]] = []
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.ClassDef):
            found.extend(_iter_scoped_functions(child, (*scope, child.name)))
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qualname = ".".join((*scope, child.name))
            found.append((qualname, child))
            found.extend(_iter_scoped_functions(child, (*scope, child.name)))
        else:
            found.extend(_iter_scoped_functions(child, scope))
    return found


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout.strip()


_BUILTIN_AND_DUNDER_NAMES = frozenset(dir(builtins)) | frozenset({
    "__file__",
    "__name__",
    "__package__",
    "__spec__",
    "__doc__",
    "__annotations__",
    "__builtins__",
    "__cached__",
    "__loader__",
    "__conditional_annotations__",
})


def _str_literals(node: ast.AST) -> set[str]:
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return {
            elt.value
            for elt in node.elts
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
        }
    return set()


def _is_globals_call(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "globals"
        and not node.args
        and not node.keywords
    )


def _extract_module_level_dynamic_defs(tree: ast.Module) -> set[str]:
    """Extract module-global bindings from walrus operators in module comprehensions and static globals() injections."""
    defined: set[str] = set()

    def _walk_module_exprs(node: ast.AST) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            return
        if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            defined.add(node.target.id)
        for child in ast.iter_child_nodes(node):
            _walk_module_exprs(child)

    for stmt in tree.body:
        _walk_module_exprs(stmt)
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if (
                    isinstance(tgt, ast.Subscript)
                    and _is_globals_call(tgt.value)
                    and isinstance(tgt.slice, ast.Constant)
                    and isinstance(tgt.slice.value, str)
                ):
                    defined.add(tgt.slice.value)
        elif (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Attribute)
            and stmt.value.func.attr == "update"
            and _is_globals_call(stmt.value.func.value)
            and stmt.value.args
            and isinstance(stmt.value.args[0], ast.Dict)
        ):
            for key in stmt.value.args[0].keys:
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    defined.add(key.value)
        elif isinstance(stmt, ast.For):
            if isinstance(stmt.target, ast.Name):
                iter_var = stmt.target.id
                writes_globals = any(
                    isinstance(b, ast.Assign)
                    and any(
                        isinstance(t, ast.Subscript)
                        and _is_globals_call(t.value)
                        and isinstance(t.slice, ast.Name)
                        and t.slice.id == iter_var
                        for t in b.targets
                    )
                    for b in stmt.body
                )
                if writes_globals:
                    defined.update(_str_literals(stmt.iter))
            elif isinstance(stmt.target, ast.Tuple) and len(stmt.target.elts) == 2:
                names_target = stmt.target.elts[1]
                if isinstance(names_target, ast.Name) and isinstance(stmt.iter, (ast.Tuple, ast.List)):
                    updates_globals = any(
                        isinstance(b, ast.Expr)
                        and isinstance(b.value, ast.Call)
                        and isinstance(b.value.func, ast.Attribute)
                        and b.value.func.attr == "update"
                        and _is_globals_call(b.value.func.value)
                        and b.value.args
                        and isinstance(b.value.args[0], ast.DictComp)
                        and any(
                            isinstance(g.iter, ast.Name) and g.iter.id == names_target.id
                            for g in b.value.args[0].generators
                        )
                        for b in stmt.body
                    )
                    if updates_globals:
                        for pair in stmt.iter.elts:
                            if isinstance(pair, (ast.Tuple, ast.List)) and len(pair.elts) == 2:
                                defined.update(_str_literals(pair.elts[1]))
    return defined


def _find_undefined_names(source: str, filename: str) -> List[Tuple[str, List[int]]]:
    tree = ast.parse(source, filename=filename)
    st = symtable.symtable(source, filename, "exec")
    mod_defined = {
        sym.get_name()
        for sym in st.get_symbols()
        if sym.is_assigned() or sym.is_imported() or sym.is_namespace()
    } | _extract_module_level_dynamic_defs(tree)
    undefined_names: set[str] = set()

    def _visit(table: symtable.SymbolTable) -> None:
        for sym in table.get_symbols():
            name = sym.get_name()
            if sym.is_referenced() and (
                sym.is_global()
                or (
                    table.get_type() == "module"
                    and not (sym.is_assigned() or sym.is_imported() or sym.is_namespace())
                )
            ):
                if name not in mod_defined and name not in _BUILTIN_AND_DUNDER_NAMES:
                    undefined_names.add(name)
        for child in table.get_children():
            _visit(child)

    _visit(st)
    if not undefined_names:
        return []
    line_map: dict[str, List[int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in undefined_names and isinstance(node.ctx, ast.Load):
            line_map.setdefault(node.id, []).append(node.lineno)
    return [(name, sorted(set(line_map.get(name, [])))) for name in sorted(undefined_names)]


class TestProductionLineBudgetsAndExports(unittest.TestCase):
    """Verify repo-level Net-Zero SLOC/file-count/CC ratchet and backward-compatible re-exports."""

    def test_repo_net_zero_sloc_file_count_and_cc_ratchet(self) -> None:
        budget = json.loads((_CI_DIR / "config" / "complexity-budget.json").read_text(encoding="utf-8"))
        prod_files = sorted(
            p for p in _CI_DIR.rglob("*.py")
            if "__pycache__" not in p.relative_to(_CI_DIR).parts
            and not p.name.startswith("test_")
            and not p.name.startswith("_test_")
            and not p.name.endswith(("_test_helpers.py", "_test_support.py"))
        )
        self.assertLessEqual(len(prod_files), budget["prod_file_count"], f"Production file count {len(prod_files)} > {budget['prod_file_count']}")
        total_sloc = 0
        cc_violations: List[Tuple[str, int, int]] = []
        depth_violations: List[Tuple[str, int, int]] = []
        max_cc, max_depth = int(budget["max_function_cc"]), int(budget["max_function_depth"])
        cc_ratchet, depth_ratchet = budget["function_cc_ratchet"], budget["function_depth_ratchet"]
        for py in prod_files:
            src = py.read_text(encoding="utf-8")
            rel_path = py.relative_to(_CI_DIR).as_posix()
            total_sloc += sum(1 for ln in src.splitlines() if (s := ln.strip()) and not s.startswith("#"))
            for qualname, n in _iter_scoped_functions(ast.parse(src, filename=str(py))):
                key = f"{rel_path}:{qualname}"
                cc, depth = _calc_cc(n), _calc_depth(n)
                cc_lim = int(cc_ratchet.get(key, max_cc))
                d_lim = int(depth_ratchet.get(key, max_depth))
                if cc > cc_lim:
                    cc_violations.append((key, cc, cc_lim))
                if depth > d_lim:
                    depth_violations.append((key, depth, d_lim))
        self.assertLessEqual(total_sloc, budget["prod_total_sloc"], f"Production SLOC {total_sloc} > {budget['prod_total_sloc']}")
        self.assertEqual(cc_violations, [], f"Function CC ratchet violations: {cc_violations}")
        self.assertEqual(depth_violations, [], f"Function depth ratchet violations: {depth_violations}")

    def test_target_module_line_budgets(self) -> None:
        budgets = {
            "release_train_promotion_split.py": 800,
            "release_train_promotion_isolation.py": 800,
            "release_train_status.py": 820,
            "pr_owner_gate.py": 800,
            "_pr_owner_gate_release_approval.py": 800,
            "_pr_owner_gate_dispatch.py": 800,
            "release_train_turbo.py": 800,
            "_release_train_turbo_lifecycle.py": 800,
            "release_train_selection_replay.py": 800,
            "release_train_git_utils.py": 950,
        }
        for filename, limit in budgets.items():
            count = len((_CI_DIR / filename).read_text(encoding="utf-8").splitlines())
            self.assertLess(count, limit, f"{filename} has {count} lines (limit < {limit})")

    def test_all_ci_production_modules_under_1000_line_baseline(self) -> None:
        # Historical non-PR legacy files >= 1,000 lines are ratcheted non-increasing;
        # every other scripts/ci production module must stay strictly < 1,000 lines.
        legacy_line_ratchet = {
            "owner_verdict.py": 1737,
            "owner_gate_state.py": 1573,
            "_release_train_attested_replay.py": 1164,
        }
        prod_files = sorted(
            p for p in _CI_DIR.rglob("*.py")
            if "__pycache__" not in p.relative_to(_CI_DIR).parts
            and not p.name.startswith("test_")
            and not p.name.startswith("_test_")
            and not p.name.endswith(("_test_helpers.py", "_test_support.py"))
        )
        violations: List[Tuple[str, int, str]] = []
        for py in prod_files:
            rel = py.relative_to(_CI_DIR).as_posix()
            count = len(py.read_text(encoding="utf-8").splitlines())
            if rel in legacy_line_ratchet:
                if count > legacy_line_ratchet[rel]:
                    violations.append((rel, count, f"<= {legacy_line_ratchet[rel]}"))
            elif count >= 1000:
                violations.append((rel, count, "< 1000"))
        self.assertEqual(violations, [], f"Production single-file line-count violations: {violations}")

    def test_public_and_internal_reexports_preserved(self) -> None:
        self.assertIs(promo_split.CIQueueTimeoutError, promo_iso.CIQueueTimeoutError)
        self.assertIs(promo_split._is_ci_queue_timeout, promo_iso._is_ci_queue_timeout)
        self.assertIs(promo_split._can_fast_forward_prefix, promo_iso._can_fast_forward_prefix)
        self.assertIs(promo_split._checkout_reset_staging, promo_iso._checkout_reset_staging)
        self.assertIs(promo_split.SubsetProbeCache, promo_iso.SubsetProbeCache)
        self.assertIs(promo_split.run_bisect_probe, promo_iso.run_bisect_probe)
        self.assertIs(owner_gate.run_bisect_probe, promo_iso.run_bisect_probe)


class TestSharedSubsetProbeCacheAndBisect(unittest.TestCase):
    """Verify SubsetProbeCache and run_bisect_probe shared by promotion split and owner gate."""

    def test_run_bisect_probe_caches_passing_subsets_and_isolates_bad_item(self) -> None:
        items = [101, 102, 103]

        def probe(subset: Sequence[int]) -> Tuple[bool, List[str], Any]:
            if 102 in subset:
                return False, ["ci failed on 102"], None
            sha = f"sha-{'-'.join(str(x) for x in subset)}"
            return True, [], sha

        ok_items, bad_items, cache = promo_iso.run_bisect_probe(
            items,
            probe_subset=probe,
            subset_key=lambda sub: tuple(sub),
        )
        self.assertEqual(ok_items, [101, 103])
        self.assertEqual(len(bad_items), 1)
        self.assertEqual(bad_items[0][0], 102)
        self.assertEqual(cache.get((101,)), "sha-101")
        self.assertEqual(cache.get((103,)), "sha-103")
        self.assertIsNone(cache.get((102,)))


class TestBareGitIsolationBoundaries(unittest.TestCase):
    """Bare-git regression tests for staging snapshot, detached HEAD restore, and isolation."""

    def _init_repo(self, root: Path) -> Tuple[Path, str]:
        work = root / "work"
        work.mkdir()
        _git(work, "init", "-b", "main")
        _git(work, "config", "user.email", "test@example.com")
        _git(work, "config", "user.name", "Test User")
        (work / "base.txt").write_text("base\n", encoding="utf-8")
        _git(work, "add", "base.txt")
        _git(work, "commit", "-m", "chore: base")
        return work, _git(work, "rev-parse", "HEAD")

    def test_detached_head_restored_and_staging_cleaned_after_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, base_sha = self._init_repo(Path(tmp))
            _git(work, "checkout", "-b", "pr-good", base_sha)
            (work / "good.txt").write_text("ok\n", encoding="utf-8")
            _git(work, "add", "good.txt")
            _git(work, "commit", "-m", "feat: good (#11)")
            good_sha = _git(work, "rev-parse", "HEAD")

            _git(work, "checkout", "-b", "pr-bad", base_sha)
            (work / "bad.txt").write_text("fail\n", encoding="utf-8")
            _git(work, "add", "bad.txt")
            _git(work, "commit", "-m", "feat: bad (#12)")
            bad_sha = _git(work, "rev-parse", "HEAD")

            # Start from detached HEAD to verify detached restore path
            _git(work, "checkout", "--detach", base_sha)

            cands = [
                promo_split.PromotionCandidate(sha=good_sha, pr_number=11, head_sha=good_sha, is_open_pr=True),
                promo_split.PromotionCandidate(sha=bad_sha, pr_number=12, head_sha=bad_sha, is_open_pr=True),
            ]

            def ci_fn(sha: str, _sub: Sequence[promo_split.PromotionCandidate]) -> Tuple[bool, List[str]]:
                files = _git(work, "ls-tree", "-r", "--name-only", sha).splitlines()
                return ("bad.txt" not in files), ([] if "bad.txt" not in files else ["bad-check"])

            head_sha, accepted, ejected = promo_split.isolate_and_build_promotion_head(
                cands,
                base_sha=base_sha,
                staging_branch="release-staging/cc-split-test",
                repo_dir=str(work),
                verify_candidate_ci=ci_fn,
                batch_size=4,
            )
            self.assertEqual([c.pr_number for c in accepted], [11])
            self.assertEqual([e.pr_number for e in ejected], [12])
            self.assertEqual(ejected[0].stage, "ci")
            self.assertEqual(head_sha, good_sha)
            # Verify detached HEAD restored and staging branch deleted
            self.assertEqual(_git(work, "rev-parse", "HEAD"), base_sha)
            sym = subprocess.run(
                ["git", "symbolic-ref", "--quiet", "HEAD"],
                cwd=str(work),
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(sym.returncode, 0)
            ref_check = subprocess.run(
                ["git", "show-ref", "--verify", "--quiet", "refs/heads/release-staging/cc-split-test"],
                cwd=str(work),
            )
            self.assertEqual(ref_check.returncode, 1)

    def test_existing_staging_branch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work, base_sha = self._init_repo(Path(tmp))
            _git(work, "branch", "release-staging/exists", base_sha)
            with self.assertRaisesRegex(RuntimeError, "temporary staging branch already exists"):
                promo_iso._validate_and_snapshot_staging_state(
                    str(work), base_sha, "release-staging/exists"
                )


class TestOpsProductionComplexityAndLineBudgets(unittest.TestCase):
    """AST complexity, nesting depth, and line-budget gate for scripts/ops/ production modules."""

    def test_ops_production_modules_under_600_lines_cc20_depth3(self) -> None:
        ops_dir = _CI_DIR.parent / "ops"
        prod_files = sorted(p for p in ops_dir.glob("*.py") if not p.name.startswith("test_"))
        self.assertGreaterEqual(len(prod_files), 3, "Expected split scripts/ops/ production modules")
        line_violations: List[Tuple[str, int]] = []
        fn_violations: List[Tuple[str, str, int, int]] = []
        for py in prod_files:
            src = py.read_text(encoding="utf-8")
            line_count = len(src.splitlines())
            if line_count >= 600:
                line_violations.append((py.name, line_count))
            tree = ast.parse(src, filename=str(py))
            for n in ast.walk(tree):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cc = _calc_cc(n)
                    depth = _calc_depth(n)
                    if cc > 20 or depth > 3:
                        fn_violations.append((py.name, n.name, cc, depth))

        self.assertEqual(line_violations, [], f"scripts/ops/ files >= 600 lines: {line_violations}")
        self.assertEqual(fn_violations, [], f"scripts/ops/ functions violating CC<=20/Depth<=3: {fn_violations}")


class TestSplitModulesNoUndefinedNames(unittest.TestCase):
    """Regression tests ensuring all scripts/ci production modules have zero undefined names and dispatch helpers execute cleanly."""

    def test_all_ci_production_modules_have_zero_undefined_names(self) -> None:
        ops_dir = _CI_DIR.parent / "ops"
        scan_roots = [_CI_DIR] + ([ops_dir] if ops_dir.is_dir() else [])
        prod_files = sorted(
            p for root in scan_roots for p in root.rglob("*.py")
            if "__pycache__" not in p.relative_to(root).parts
            and not p.name.startswith("test_")
            and not p.name.startswith("_test_")
            and not p.name.endswith(("_test_helpers.py", "_test_support.py"))
        )
        self.assertGreaterEqual(len(prod_files), 70, f"Expected full scripts/ci+ops production set, got {len(prod_files)}")
        violations: List[Tuple[str, str, List[int]]] = []
        for path in prod_files:
            rel_path = path.relative_to(_CI_DIR.parent).as_posix()
            source = path.read_text(encoding="utf-8")
            for name, lines in _find_undefined_names(source, str(path)):
                violations.append((rel_path, name, lines))
        self.assertEqual(violations, [], f"Undefined global names in scripts/ci production modules: {violations}")

    def test_undefined_name_checker_detects_missing_symbol_and_allows_walrus(self) -> None:
        src = (
            "VALS = frozenset(v for x in (1, 2) if (v := x) > 0)\n"
            "def f():\n"
            "    return missing_helper()\n"
        )
        self.assertEqual(_find_undefined_names(src, "<synthetic>"), [("missing_helper", [3])])

    def test_default_post_pr_comment_cli_args_and_error_classification(self) -> None:
        from scripts.ci import _pr_owner_gate_dispatch as dispatch_mod

        repo = "oahcom/AiMemoryBrainArchitecture"
        ok_proc = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc) as run_mock:
            dispatch_mod._default_post_pr_comment(repo, 4537, "hello")
        run_mock.assert_called_once()
        self.assertEqual(
            run_mock.call_args.args[0],
            ["gh", "pr", "comment", "4537", "--repo", repo, "--body", "hello"],
        )
        self.assertEqual(run_mock.call_args.kwargs.get("timeout"), 30)

        transient_proc = subprocess.CompletedProcess(
            args=["gh"], returncode=1, stdout="", stderr="HTTP 502 Bad Gateway",
        )
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=transient_proc):
            with self.assertRaises(dispatch_mod.TransientOwnerReviewError):
                dispatch_mod._default_post_pr_comment(repo, 4537, "hello")

        non_transient_proc = subprocess.CompletedProcess(
            args=["gh"], returncode=1, stdout="", stderr="permission denied: resource not accessible",
        )
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=non_transient_proc):
            with self.assertRaises(RuntimeError) as ctx:
                dispatch_mod._default_post_pr_comment(repo, 4537, "hello")
            self.assertNotIsInstance(ctx.exception, dispatch_mod.TransientOwnerReviewError)

    def test_default_remove_retry_label_cli_args_and_non_blocking_error(self) -> None:
        from scripts.ci import _pr_owner_gate_dispatch as dispatch_mod

        repo = "oahcom/AiMemoryBrainArchitecture"
        ok_proc = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc) as run_mock:
            dispatch_mod._default_remove_retry_label(repo, 4537)
        run_mock.assert_called_once()
        self.assertEqual(
            run_mock.call_args.args[0],
            ["gh", "pr", "edit", "4537", "--repo", repo, "--remove-label", dispatch_mod.RETRY_LABEL],
        )
        self.assertEqual(run_mock.call_args.kwargs.get("timeout"), 20)

        err_proc = subprocess.CompletedProcess(args=["gh"], returncode=1, stdout="", stderr="label not found")
        stderr_buf = io.StringIO()
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=err_proc):
            with mock.patch("sys.stderr", stderr_buf):
                dispatch_mod._default_remove_retry_label(repo, 4537)
        self.assertIn("rc=1", stderr_buf.getvalue())

    def test_default_rerun_failed_pr_gate_branches_and_filters(self) -> None:
        from scripts.ci import _pr_owner_gate_dispatch as dispatch_mod

        repo = "oahcom/AiMemoryBrainArchitecture"
        head = "a" * 40
        ok_proc = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")

        # 1. Happy path: failure before only_before_created_at triggers rerun with exact CLI args.
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc) as run_mock:
            with mock.patch.object(
                owner_gate,
                "_gh_json",
                return_value=[
                    {"databaseId": 999, "conclusion": "failure", "createdAt": "2026-12-22T00:00:00Z"},
                ],
            ):
                rerun_count = dispatch_mod._default_rerun_failed_pr_gate(
                    repo, head, only_before_created_at="2026-12-22T00:30:00Z",
                )
        self.assertEqual(rerun_count, 1)
        run_mock.assert_called_once()
        self.assertEqual(
            run_mock.call_args.args[0],
            ["gh", "run", "rerun", "999", "--repo", repo, "--failed"],
        )
        self.assertEqual(run_mock.call_args.kwargs.get("timeout"), 30)

        # 2. conclusion != "failure" skips rerun.
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc) as run_mock:
            with mock.patch.object(
                owner_gate,
                "_gh_json",
                return_value=[
                    {"databaseId": 1000, "conclusion": "success", "createdAt": "2026-12-22T00:00:00Z"},
                ],
            ):
                self.assertEqual(dispatch_mod._default_rerun_failed_pr_gate(repo, head), 0)
        run_mock.assert_not_called()

        # 3. only_before_created_at filter skips runs at or after the receipt timestamp, and invalid timestamps.
        for cutoff in ("2026-12-22T00:00:00Z", "2026-12-21T23:59:59Z", "invalid-ts"):
            with mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc) as run_mock:
                with mock.patch.object(
                    owner_gate,
                    "_gh_json",
                    return_value=[
                        {"databaseId": 1001, "conclusion": "failure", "createdAt": "2026-12-22T00:00:00Z"},
                    ],
                ):
                    self.assertEqual(
                        dispatch_mod._default_rerun_failed_pr_gate(repo, head, only_before_created_at=cutoff),
                        0,
                    )
            run_mock.assert_not_called()

    def test_trusted_run1_status_from_comments_positive_and_negative_boundaries(self) -> None:
        from scripts.ci import _pr_owner_gate_dispatch as dispatch_mod

        head = "a" * 40
        other_head = "b" * 40
        trusted = frozenset({"oahcom0831"})

        # Positive: trusted author, matching head, fenced run=2/2 ignored, real run=1/2 passed -> True.
        comments = [
            {
                "author": {"login": "oahcom0831"},
                "body": f"```text\n<!-- aimba-owner-gate: run=2/2 head={head} status=rejected -->\n```\n"
                f"<!-- aimba-owner-gate: run=1/2 head={head} status=passed -->",
            }
        ]
        self.assertTrue(
            dispatch_mod._trusted_run1_status_from_comments(comments, head_sha=head, trusted_logins=trusted)
        )

        # Negative: untrusted author is ignored -> None.
        untrusted_comments = [
            {
                "author": {"login": "random-attacker"},
                "body": f"<!-- aimba-owner-gate: run=1/2 head={head} status=passed -->",
            }
        ]
        self.assertIsNone(
            dispatch_mod._trusted_run1_status_from_comments(untrusted_comments, head_sha=head, trusted_logins=trusted)
        )

        # Negative: mismatched head_sha is ignored -> None.
        mismatched_head_comments = [
            {
                "author": {"login": "oahcom0831"},
                "body": f"<!-- aimba-owner-gate: run=1/2 head={other_head} status=passed -->",
            }
        ]
        self.assertIsNone(
            dispatch_mod._trusted_run1_status_from_comments(
                mismatched_head_comments, head_sha=head, trusted_logins=trusted,
            )
        )

        # Negative: missing / empty comments -> None.
        self.assertIsNone(
            dispatch_mod._trusted_run1_status_from_comments([], head_sha=head, trusted_logins=trusted)
        )


if __name__ == "__main__":
    unittest.main()
