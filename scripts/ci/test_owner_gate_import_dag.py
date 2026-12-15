#!/usr/bin/env python3
"""Static AST import DAG regression tests for PR owner-gate control-plane modules."""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import unittest
from collections import deque
from pathlib import Path

_CI_DIR = Path(__file__).resolve().parent
_REPO_ROOT = str(_CI_DIR.parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)


def _resolve_ci_import(raw_module: str | None, *, level: int, ci_modules: set[str]) -> str | None:
    if level > 0:
        if not raw_module:
            return None
        cand = raw_module.split(".")[0]
        return cand if cand in ci_modules else None
    if not raw_module:
        return None
    parts = raw_module.split(".")
    if parts[0] == "scripts" and len(parts) >= 3 and parts[1] == "ci":
        cand = parts[2]
    elif parts[0] == "ci" and len(parts) >= 2:
        cand = parts[1]
    elif len(parts) == 1:
        cand = parts[0]
    else:
        return None
    return cand if cand in ci_modules else None


def _build_ci_import_graph(ci_dir: Path) -> dict[str, set[str]]:
    module_files = {
        p.stem: p
        for p in sorted(ci_dir.glob("*.py"))
        if not p.name.startswith("test_") and p.name != "__init__.py"
    }
    ci_modules = set(module_files)
    graph: dict[str, set[str]] = {name: set() for name in ci_modules}
    for name, path in module_files.items():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                target = _resolve_ci_import(node.module, level=node.level, ci_modules=ci_modules)
                if target and target != name:
                    graph[name].add(target)
                elif node.module in ("scripts.ci", "ci") or (node.level > 0 and not node.module):
                    for alias in node.names:
                        if alias.name in ci_modules and alias.name != name:
                            graph[name].add(alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    target = _resolve_ci_import(alias.name, level=0, ci_modules=ci_modules)
                    if target and target != name:
                        graph[name].add(target)
    return graph


def _can_reach(graph: dict[str, set[str]], start: str, goal: str) -> list[str] | None:
    visited = {start}
    queue: deque[tuple[str, list[str]]] = deque([(start, [start])])
    while queue:
        cur, path = queue.popleft()
        for nxt in sorted(graph.get(cur, ())):
            if nxt == goal:
                return [*path, nxt]
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, [*path, nxt]))
    return None


def _tarjan_sccs(graph: dict[str, set[str]]) -> list[list[str]]:
    index = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(graph.get(v, ())):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for node in sorted(graph):
        if node not in indices:
            strongconnect(node)
    return sccs


class TestOwnerGateImportDag(unittest.TestCase):
    def test_owner_gate_gh_does_not_import_owner_gate_state(self) -> None:
        graph = _build_ci_import_graph(_CI_DIR)
        path = _can_reach(graph, "_release_train_pr_owner_gate_gh", "_release_train_owner_gate_state")
        self.assertIsNone(
            path,
            f"Unexpected import cycle path from _release_train_pr_owner_gate_gh to _release_train_owner_gate_state: {path}",
        )
        for comp in _tarjan_sccs(graph):
            self.assertNotIn(
                "_release_train_pr_owner_gate_gh",
                comp,
                f"_release_train_pr_owner_gate_gh must remain acyclic (found in SCC {comp})",
            )

    def test_auto_merge_does_not_import_pr_owner_gate(self) -> None:
        graph = _build_ci_import_graph(_CI_DIR)
        path = _can_reach(graph, "_release_train_auto_merge", "release_train_pr_owner_gate")
        self.assertIsNone(
            path,
            f"Unexpected import cycle path from _release_train_auto_merge to release_train_pr_owner_gate: {path}",
        )
        for comp in _tarjan_sccs(graph):
            self.assertFalse(
                {"_release_train_auto_merge", "release_train_pr_owner_gate"}.issubset(comp),
                f"_release_train_auto_merge and release_train_pr_owner_gate share SCC {comp}",
            )

    def test_reexport_symbol_identity_preserved(self) -> None:
        from scripts.ci import _release_train_auto_merge as auto_merge
        from scripts.ci import _release_train_diff_fingerprint as diff_fp
        from scripts.ci import _release_train_owner_gate_state as gate_state
        from scripts.ci import _release_train_pr_owner_gate_gh as gate_gh
        from scripts.ci import release_train_pr_owner_gate as owner_gate

        self.assertIs(gate_state._comment_author_login, gate_gh._comment_author_login)
        self.assertIs(owner_gate._comment_author_login, gate_gh._comment_author_login)
        self.assertIs(auto_merge.parse_trusted_receipts, diff_fp.parse_trusted_receipts)
        self.assertIs(owner_gate.parse_trusted_receipts, diff_fp.parse_trusted_receipts)

    def test_turbo_five_modules_have_no_scc(self) -> None:
        graph = _build_ci_import_graph(_CI_DIR)
        self.assertNotIn("release_train_status", graph["_release_train_turbo_helpers"])
        self.assertNotIn("release_train_turbo", graph["release_train"])
        self.assertNotIn("release_train", graph["release_train_boarding_eval"])
        self.assertNotIn("release_train", graph["release_train_status"])
        self.assertNotIn("_release_train_turbo_helpers", graph["pr_preflight_cli"])
        eliminated_turbo_train_modules = (
            "_release_train_turbo_helpers",
            "_release_train_turbo_helpers_impl",
            "pr_preflight_cli",
            "release_train",
            "release_train_boarding_eval",
            "release_train_locking",
            "release_train_main_sync",
            "release_train_phase2",
            "release_train_pr_owner_gate",
            "release_train_promotion_entry",
            "release_train_promotion_split",
            "release_train_single_pr",
            "release_train_stages",
            "release_train_status",
            "release_train_turbo",
        )
        known_non_turbo_scc_modules = frozenset({
            # Pre-existing 2-module retry SCC (non-Turbo)
            "gh_transient_retry",
            "gh_transient_retry_helpers",
            # Pre-existing 16-module approval/evidence/selection/github SCC (non-Turbo)
            "_release_train_diff_fingerprint",
            "_release_train_github_helpers",
            "_release_train_owner_gate_state",
            "release_approval",
            "release_train_drift_gate",
            "release_train_evidence",
            "release_train_evidence_schema",
            "release_train_gemini_pr_receipts",
            "release_train_gemini_receipts",
            "release_train_github",
            "release_train_integration",
            "release_train_integration_evidence",
            "release_train_owner_rejection",
            "release_train_owner_scope",
            "release_train_selection",
            "release_train_selection_replay",
        })
        sccs = _tarjan_sccs(graph)
        for comp in sccs:
            for mod in eliminated_turbo_train_modules:
                self.assertNotIn(mod, comp, f"{mod} must not appear in any Tarjan SCC (found in {comp})")
            unexpected = sorted(set(comp) - known_non_turbo_scc_modules)
            self.assertEqual(
                unexpected,
                [],
                f"Unexpected acyclic scripts/ci module(s) regressed into Tarjan SCC {comp}: {unexpected}",
            )

    def test_turbo_helpers_mixed_import_path_preserves_single_module_identity(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{_REPO_ROOT}{os.pathsep}{_CI_DIR}"
        base_checks = [
            "assert pkg is bare, (pkg, bare)",
            "assert pkg.classify_retry_outcome_impl is bare.classify_retry_outcome_impl",
            "assert pkg.classify_retry_outcome is bare.classify_retry_outcome",
            "assert pkg.DigestCheckResult is bare.DigestCheckResult",
            "res = bare.DigestCheckResult(ready=True, reason='ok')",
            "assert isinstance(res, pkg.DigestCheckResult)",
        ]
        orders = (
            (
                "import _release_train_turbo_helpers as bare",
                "from scripts.ci import _release_train_turbo_helpers as pkg",
            ),
            (
                "import scripts.ci._release_train_turbo_helpers as pkg",
                "import _release_train_turbo_helpers as bare",
            ),
            (
                "import scripts.ci.release_train as rt",
                "from scripts.ci import _release_train_turbo_helpers as pkg",
                "import _release_train_turbo_helpers as bare",
                "import scripts.ci.release_train_turbo as turbo",
                "assert rt.classify_retry_outcome is pkg.classify_retry_outcome_impl",
                "assert turbo.classify_retry_outcome is pkg.classify_retry_outcome_impl",
            ),
            (
                "import release_train as rt",
                "from scripts.ci import _release_train_turbo_helpers as pkg",
                "import _release_train_turbo_helpers as bare",
                "import release_train_turbo as turbo",
                "assert rt.classify_retry_outcome is pkg.classify_retry_outcome_impl",
                "assert turbo.classify_retry_outcome is pkg.classify_retry_outcome_impl",
            ),
        )
        for steps in orders:
            code = "\n".join([*steps, *base_checks])
            proc = subprocess.run(
                [sys.executable, "-c", code],
                cwd=_REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"steps={steps!r} stdout={proc.stdout!r} stderr={proc.stderr!r}",
            )


    def test_turbo_helpers_concurrent_bare_package_import_waits_for_canonical_impl(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{_REPO_ROOT}{os.pathsep}{_CI_DIR}"
        code = r"""
import importlib.abc
import importlib.machinery
import sys
import threading

import scripts.ci

entered = threading.Event()
bare_entered = threading.Event()
release = threading.Event()
seen = {}

class DelayedLoader(importlib.abc.Loader):
    def __init__(self, original):
        self.original = original
    def create_module(self, spec):
        create = getattr(self.original, "create_module", None)
        return create(spec) if create else None
    def exec_module(self, module):
        entered.set()
        if not release.wait(5):
            raise RuntimeError("dependency import gate timed out")
        self.original.exec_module(module)

class DelayedFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "_release_train_turbo_helpers":
            bare_entered.set()
            return importlib.machinery.PathFinder.find_spec(fullname, path)
        if fullname == "scripts.ci.release_train_common":
            spec = importlib.machinery.PathFinder.find_spec(fullname, path)
            if spec is None or spec.loader is None:
                raise ImportError("could not locate real release_train_common")
            return importlib.machinery.ModuleSpec(
                fullname, DelayedLoader(spec.loader), origin=spec.origin
            )
        return None

sys.meta_path.insert(0, DelayedFinder())
sys.path.insert(0, __import__("os").path.join(__import__("os").getcwd(), "scripts", "ci"))

def load_package():
    try:
        import scripts.ci._release_train_turbo_helpers as module
        seen["package"] = module
    except BaseException as exc:
        seen["package_error"] = repr(exc)

def load_bare():
    try:
        import _release_train_turbo_helpers as module
        seen["bare"] = module
    except BaseException as exc:
        seen["bare_error"] = repr(exc)

a = threading.Thread(target=load_package)
a.start()
assert entered.wait(5), "package import never reached delayed dependency"
b = threading.Thread(target=load_bare)
b.start()
assert bare_entered.wait(5), "bare import never entered import resolution"
release.set()
a.join(10)
b.join(10)
assert not a.is_alive() and not b.is_alive(), (a.is_alive(), b.is_alive())
assert "package_error" not in seen, seen
assert "bare_error" not in seen, seen
assert seen["package"] is seen["bare"], (seen["package"], seen["bare"])
assert hasattr(seen["package"], "classify_retry_outcome_impl")
print("CONCURRENT_CANONICAL_IMPORT=PASS")
"""
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=_REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"stdout={proc.stdout!r} stderr={proc.stderr!r}",
        )


if __name__ == "__main__":
    unittest.main()
