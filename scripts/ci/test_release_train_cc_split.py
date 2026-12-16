"""Regression tests for production file <1,000-line split and CC degradation (Issue #109)."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, List, Sequence, Tuple

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import release_train_boarding_eval as boarding_eval
import pr_owner_gate as owner_gate
import release_train_promotion_isolation as promo_iso
import release_train_promotion_split as promo_split
import release_train_status as train_status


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
    """Verify <1,000-line production cap and backward-compatible re-exports."""

    def test_zero_production_files_at_or_above_1000_lines(self) -> None:
        violations: List[Tuple[str, int]] = []
        _WAVE1B_CONSOLIDATED = {"owner_verdict.py", "owner_gate_state.py", "pr_owner_gate.py"}
        for py in sorted(_CI_DIR.glob("*.py")):
            if py.name.startswith("test_") or py.name in _WAVE1B_CONSOLIDATED:
                continue
            line_count = len(py.read_text(encoding="utf-8").splitlines())
            if line_count >= 1000:
                violations.append((py.name, line_count))
        self.assertEqual(violations, [], f"Production files >= 1000 lines: {violations}")

    def test_target_module_line_budgets(self) -> None:
        budgets = {
            "release_train_promotion_split.py": 800,
            "release_train_promotion_isolation.py": 800,
            "release_train_status.py": 820,
            "release_train_boarding_eval.py": 600,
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
        self.assertIs(train_status.evaluate_pr_boarding, boarding_eval.evaluate_pr_boarding)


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


class TestBoardingEvalDecomposition(unittest.TestCase):
    """Verify deterministic action priority in decomposed release_train_boarding_eval."""

    def test_deterministic_action_priority(self) -> None:
        base_kwargs = dict(
            train="OPEN_FOR_INTEGRATION",
            train_state={"today_branch": "release/2026-12-10"},
            number=42,
            state="open",
            draft=False,
            expected="release/2026-12-10",
            base="main",
            allowed_bases={"main", "release/2026-12-10"},
            blocked=[],
            checks_status="SUCCESS",
            evidence_ok=True,
            verdict_checks=[],
            require_ready_label=False,
            ready_label="ready-for-release-train",
            labels=[],
            reasons=[],
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        # Eligible on main recommends optional daytime base switch
        action_main = boarding_eval._select_deterministic_boarding_action(**base_kwargs)
        self.assertIn("22:00 CST release train", action_main)
        self.assertIn("base=release/2026-12-10", action_main)

        # Eligible on today_branch
        action_today = boarding_eval._select_deterministic_boarding_action(
            **{**base_kwargs, "base": "release/2026-12-10"}
        )
        self.assertEqual(action_today, "PR is ready to board the release train.")

        # PROTECTION_MISSING includes today_branch name
        action_prot = boarding_eval._select_deterministic_boarding_action(
            **{**base_kwargs, "train": "PROTECTION_MISSING"}
        )
        self.assertIn("release/2026-12-10", action_prot)

        # Draft takes precedence over CI failure
        action_draft = boarding_eval._select_deterministic_boarding_action(
            **{**base_kwargs, "draft": True, "checks_status": "FAILURE"}
        )
        self.assertEqual(action_draft, "Mark PR #42 ready for review, then rerun preflight.")



class TestOpsProductionComplexityAndLineBudgets(unittest.TestCase):
    """AST complexity, nesting depth, and line-budget gate for scripts/ops/ production modules."""

    def test_ops_production_modules_under_600_lines_cc20_depth3(self) -> None:
        import ast

        ops_dir = _CI_DIR.parent / "ops"
        prod_files = sorted(p for p in ops_dir.glob("*.py") if not p.name.startswith("test_"))
        self.assertGreaterEqual(len(prod_files), 3, "Expected split scripts/ops/ production modules")

        control_nodes = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)

        def calc_cc(node: ast.AST) -> int:
            cc = 1
            for n in ast.walk(node):
                if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
                    cc += 1
                elif isinstance(n, ast.BoolOp):
                    cc += len(n.values) - 1
                elif isinstance(n, ast.comprehension):
                    cc += 1 + len(n.ifs)
            return cc

        def calc_depth(node: ast.AST, current: int = 0) -> int:
            best = current
            for child in ast.iter_child_nodes(node):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                inc = 1 if isinstance(child, control_nodes) else 0
                best = max(best, calc_depth(child, current + inc))
            return best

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
                    cc = calc_cc(n)
                    depth = calc_depth(n)
                    if cc > 20 or depth > 3:
                        fn_violations.append((py.name, n.name, cc, depth))

        self.assertEqual(line_violations, [], f"scripts/ops/ files >= 600 lines: {line_violations}")
        self.assertEqual(fn_violations, [], f"scripts/ops/ functions violating CC<=20/Depth<=3: {fn_violations}")


if __name__ == "__main__":
    unittest.main()
