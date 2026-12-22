"""Regression tests for repo-level Net-Zero SLOC/complexity ratchet and CC degradation."""
from __future__ import annotations

import ast
import builtins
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
        }
        for filename, limit in budgets.items():
            count = len((_CI_DIR / filename).read_text(encoding="utf-8").splitlines())
            self.assertLess(count, limit, f"{filename} has {count} lines (limit < {limit})")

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
    """Regression tests ensuring PR #447 split modules have zero undefined names and dispatch helpers execute cleanly."""

    _SPLIT_MODULES = (
        "_pr_owner_gate_dispatch.py",
        "_pr_owner_gate_release_approval.py",
        "_release_train_turbo_lifecycle.py",
        "owner_gate_http_trigger.py",
        "pr_owner_gate.py",
        "release_train_turbo.py",
    )

    def test_split_modules_have_zero_undefined_names(self) -> None:
        builtin_names = set(dir(builtins)) | {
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
        }
        violations: List[Tuple[str, str, List[int]]] = []
        for filename in self._SPLIT_MODULES:
            path = _CI_DIR / filename
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            st = symtable.symtable(source, str(path), "exec")
            mod_defined = {
                sym.get_name()
                for sym in st.get_symbols()
                if sym.is_assigned() or sym.is_imported() or sym.is_namespace()
            }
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
                        if name not in mod_defined and name not in builtin_names:
                            undefined_names.add(name)
                for child in table.get_children():
                    _visit(child)

            _visit(st)
            if undefined_names:
                line_map: dict[str, List[int]] = {}
                for node in ast.walk(tree):
                    if isinstance(node, ast.Name) and node.id in undefined_names and isinstance(node.ctx, ast.Load):
                        line_map.setdefault(node.id, []).append(node.lineno)
                for name in sorted(undefined_names):
                    violations.append((filename, name, sorted(set(line_map.get(name, [])))))
        self.assertEqual(violations, [], f"Undefined global names in split modules: {violations}")

    def test_pr_owner_gate_dispatch_helpers_execute_without_name_error(self) -> None:
        from scripts.ci import _pr_owner_gate_dispatch as dispatch_mod

        ok_proc = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")
        with mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc) as run_mock:
            dispatch_mod._default_post_pr_comment("oahcom/AiMemoryBrainArchitecture", 4537, "hello")
            dispatch_mod._default_remove_retry_label("oahcom/AiMemoryBrainArchitecture", 4537)
            with mock.patch.object(
                owner_gate,
                "_gh_json",
                return_value=[{"databaseId": 999, "conclusion": "failure", "createdAt": "2026-12-22T00:00:00Z"}],
            ):
                rerun_count = dispatch_mod._default_rerun_failed_pr_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    "a" * 40,
                )
        self.assertEqual(rerun_count, 1)
        self.assertEqual(run_mock.call_count, 3)

        head = "a" * 40
        comments = [
            {
                "author": {"login": "oahcom0831"},
                "body": f"```text\n<!-- aimba-owner-gate: run=2/2 head={head} status=rejected -->\n```\n"
                f"<!-- aimba-owner-gate: run=1/2 head={head} status=passed -->",
            }
        ]
        self.assertTrue(
            dispatch_mod._trusted_run1_status_from_comments(
                comments,
                head_sha=head,
                trusted_logins=frozenset({"oahcom0831"}),
            )
        )


if __name__ == "__main__":
    unittest.main()
