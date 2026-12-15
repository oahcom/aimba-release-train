#!/usr/bin/env python3
"""Static AST import DAG regression tests for PR owner-gate control-plane modules."""
from __future__ import annotations

import ast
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
        if not p.name.startswith(("test_", "_test_")) and p.name != "__init__.py"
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
        from scripts.ci import _release_train_owner_gate_models as gate_models
        from scripts.ci import _release_train_owner_gate_state as gate_state
        from scripts.ci import _release_train_pr_owner_gate_gh as gate_gh
        from scripts.ci import _release_train_turbo_helpers as turbo_helpers
        from scripts.ci import release_train_common as common
        from scripts.ci import release_train_drift_gate as drift_gate
        from scripts.ci import release_train_github as github_mod
        from scripts.ci import release_train_owner_scope as owner_scope
        from scripts.ci import release_train_pr_owner_gate as owner_gate
        from scripts.ci import release_train_selection as selection

        self.assertIs(gate_state._comment_author_login, gate_gh._comment_author_login)
        self.assertIs(owner_gate._comment_author_login, gate_gh._comment_author_login)
        self.assertIs(owner_gate._default_get_pr_comments, gate_gh._default_get_pr_comments)
        self.assertIs(gate_state.OwnerGateReceipt, gate_models.OwnerGateReceipt)
        self.assertIs(gate_state.PRGateAction, gate_models.PRGateAction)
        self.assertIs(gate_state.OwnerReviewOutcome, gate_models.OwnerReviewOutcome)
        self.assertIs(gate_state.OwnerReviewProtocolBugError, gate_models.OwnerReviewProtocolBugError)
        self.assertIs(gate_state.TransientOwnerReviewError, gate_models.TransientOwnerReviewError)
        self.assertIs(owner_gate.OwnerGateReceipt, gate_models.OwnerGateReceipt)
        self.assertIs(owner_gate.PRGateAction, gate_models.PRGateAction)
        self.assertIs(owner_gate.OwnerReviewOutcome, gate_models.OwnerReviewOutcome)
        self.assertIs(owner_gate.OwnerReviewProtocolBugError, gate_models.OwnerReviewProtocolBugError)
        self.assertIs(owner_gate.TransientOwnerReviewError, gate_models.TransientOwnerReviewError)
        self.assertIs(auto_merge.parse_trusted_receipts, diff_fp.parse_trusted_receipts)
        self.assertIs(owner_gate.parse_trusted_receipts, diff_fp.parse_trusted_receipts)
        self.assertIs(selection.BLOCKING_LABELS, common.BLOCKING_LABELS)
        self.assertIs(turbo_helpers.run_interruptible_subprocess, common.run_interruptible_subprocess)
        self.assertIs(github_mod.build_github_git_env, common.build_github_git_env)
        self.assertIs(drift_gate.scope_owner_review_context, owner_scope.scope_owner_review_context)
        self.assertIs(drift_gate.filter_diff_summary_for_domain, owner_scope.filter_diff_summary_for_domain)
        self.assertIs(drift_gate.log_domain_prompt_scope, owner_scope.log_domain_prompt_scope)

    def test_layer0_owner_scope_and_common_have_zero_reverse_imports(self) -> None:
        graph = _build_ci_import_graph(_CI_DIR)
        forbidden = {
            "release_approval",
            "release_train_drift_gate",
            "release_train_selection",
            "_release_train_turbo_helpers",
            "release_train_github",
        }
        self.assertEqual(graph["release_train_common"] & forbidden, set())
        self.assertEqual(graph["release_train_common"], set())
        self.assertEqual(graph["release_train_owner_scope"] & forbidden, set())
        self.assertIsNone(_can_reach(graph, "release_train_owner_scope", "release_approval"))
        self.assertIsNone(_can_reach(graph, "release_train_drift_gate", "release_approval"))
        self.assertNotIn("release_train_drift_gate", graph["release_approval"])
        for comp in _tarjan_sccs(graph):
            self.assertNotIn("release_train_owner_scope", comp)
            self.assertNotIn("release_train_common", comp)
            self.assertNotIn("release_train_drift_gate", comp)

    def test_owner_gate_state_and_preflight_cli_reverse_edges_broken(self) -> None:
        graph = _build_ci_import_graph(_CI_DIR)
        self.assertEqual(graph["_release_train_owner_gate_models"], set())
        self.assertNotIn("release_train_selection", graph["_release_train_owner_gate_state"])
        self.assertNotIn("_release_train_turbo_helpers", graph["pr_preflight_cli"])
        self.assertIsNone(_can_reach(graph, "pr_preflight_cli", "_release_train_turbo_helpers"))
        for comp in _tarjan_sccs(graph):
            self.assertNotIn("pr_preflight_cli", comp)
            self.assertNotIn("_release_train_diff_fingerprint", comp)
            self.assertNotIn("_release_train_owner_gate_state", comp)
            self.assertNotIn("_release_train_owner_gate_models", comp)

    def test_release_approval_and_owner_rejection_have_no_scc(self) -> None:
        graph = _build_ci_import_graph(_CI_DIR)
        self.assertNotIn("release_train_owner_rejection", graph["release_approval"])
        self.assertIsNone(_can_reach(graph, "release_approval", "release_train_owner_rejection"))
        for comp in _tarjan_sccs(graph):
            self.assertNotIn("release_approval", comp, f"release_approval found in SCC {comp}")
            self.assertNotIn("release_train_owner_rejection", comp, f"release_train_owner_rejection found in SCC {comp}")

    def test_owner_scope_mixed_import_path_preserves_single_module_identity(self) -> None:
        import os
        import subprocess

        env = dict(os.environ)
        env["PYTHONPATH"] = f"{_REPO_ROOT}{os.pathsep}{_CI_DIR}"
        for first_import, second_import in (
            ("import release_train_owner_scope as bare", "import scripts.ci.release_train_owner_scope as pkg"),
            ("import scripts.ci.release_train_owner_scope as pkg", "import release_train_owner_scope as bare"),
        ):
            code = "\n".join([
                first_import,
                second_import,
                "import scripts.ci.release_train_drift_gate as drift_gate",
                "assert pkg is bare, (pkg, bare)",
                "assert pkg.DomainScopeResult is bare.DomainScopeResult",
                "res = bare.DomainScopeResult('C', False, 1, 1, 10, 10, ('a.rs',), 's', '')",
                "assert isinstance(res, pkg.DomainScopeResult)",
                "assert drift_gate.scope_owner_review_context is bare.scope_owner_review_context",
                "assert drift_gate.scope_owner_review_context is pkg.scope_owner_review_context",
            ])
            proc = subprocess.run(
                [sys.executable, "-c", code],
                cwd=_REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout!r} stderr={proc.stderr!r}")

    def test_models_and_verdict_mixed_import_path_preserves_single_module_identity(self) -> None:
        import os
        import subprocess

        env = dict(os.environ)
        env["PYTHONPATH"] = f"{_REPO_ROOT}{os.pathsep}{_CI_DIR}"
        cases = (
            (
                "_release_train_owner_gate_models",
                [
                    "assert pkg is bare, (pkg, bare)",
                    "assert pkg.OwnerGateReceipt is bare.OwnerGateReceipt",
                    "assert pkg.PRGateAction is bare.PRGateAction",
                    "assert pkg.OwnerReviewProtocolBugError is bare.OwnerReviewProtocolBugError",
                    "rec = bare.OwnerGateReceipt(run=1, head='a' * 40, status='passed')",
                    "assert isinstance(rec, pkg.OwnerGateReceipt)",
                ],
            ),
            (
                "_release_approval_verdict",
                [
                    "assert pkg is bare, (pkg, bare)",
                    "assert pkg.OwnerApproval is bare.OwnerApproval",
                    "assert pkg.ApprovalGateDecision is bare.ApprovalGateDecision",
                    "ap = bare.OwnerApproval(owner='A', release_sha='a' * 40, session_id='s1', verdict='APPROVE')",
                    "assert isinstance(ap, pkg.OwnerApproval)",
                ],
            ),
        )
        for mod_name, checks in cases:
            for first_import, second_import in (
                (f"import {mod_name} as bare", f"from scripts.ci import {mod_name} as pkg"),
                (f"import scripts.ci.{mod_name} as pkg", f"import {mod_name} as bare"),
            ):
                code = "\n".join([first_import, second_import, *checks])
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
                    msg=f"mod={mod_name} order=({first_import}, {second_import}) stdout={proc.stdout!r} stderr={proc.stderr!r}",
                )


if __name__ == "__main__":
    unittest.main()
