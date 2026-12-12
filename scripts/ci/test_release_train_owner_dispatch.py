"""Boundary and complexity regression tests for scripts/ci/release_train_owner_dispatch.py."""
from __future__ import annotations

import ast
import io
import sys
import threading
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train_owner_dispatch as flat_od
from scripts.ci import release_train_owner_dispatch as pkg_od

_BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.ExceptHandler,
    ast.IfExp,
    ast.comprehension,
)
_NEST_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
)


def _ast_cc(node: ast.AST) -> int:
    cc = 1
    for child in ast.walk(node):
        if isinstance(child, _BRANCH_NODES):
            cc += 1
        elif isinstance(child, ast.BoolOp):
            cc += len(child.values) - 1
    return cc


def _ast_max_depth(node: ast.AST, depth: int = 0) -> int:
    best = depth
    for child in ast.iter_child_nodes(node):
        inc = 1 if isinstance(child, _NEST_NODES) else 0
        best = max(best, _ast_max_depth(child, depth + inc))
    return best


def _make_approval(owner: str, sid: str, verdict: str = "APPROVE") -> SimpleNamespace:
    return SimpleNamespace(owner=owner, session_id=sid, verdict=verdict)


class _FakeRa:
    def __init__(self, *, reply: str = "ok", sid: str = "sid-1", parsed: object = None, parse_reason: str = "ok") -> None:
        self.reply = reply
        self.sid = sid
        self.parsed = parsed
        self.parse_reason = parse_reason
        self.dispatched: list[str] = []

    def dispatch_owner_eval_with_retry(self, _argv, prompt, **_kw):
        self.dispatched.append(prompt)
        return self.reply, self.sid

    def parse_owner_approval(self, _raw, **_kw):
        return self.parsed, self.parse_reason


class TestReleaseTrainOwnerDispatch(unittest.TestCase):
    def test_complexity_line_cap_and_import_compat(self) -> None:
        src_path = Path(__file__).resolve().parent / "release_train_owner_dispatch.py"
        src = src_path.read_text(encoding="utf-8")
        self.assertLess(len(src.splitlines()), 600)
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.assertLessEqual(_ast_cc(node), 20, f"{node.name} CC exceeded 20")
                self.assertLessEqual(_ast_max_depth(node), 3, f"{node.name} depth exceeded 3")

        for sym in (
            "DEFAULT_OWNER_MAX_WORKERS",
            "_lookup_reusable_owner_approval",
            "_dispatch_and_verify_owner",
            "eval_owner_via_cmd",
            "dispatch_stage1_module_owners",
        ):
            self.assertTrue(hasattr(flat_od, sym), f"flat import missing {sym}")
            self.assertTrue(hasattr(pkg_od, sym), f"package import missing {sym}")

        # Verify zero DAG cycles involving release_train_owner_dispatch across scripts/ci
        ci_dir = Path(__file__).resolve().parent
        py_files = {f.stem: f for f in ci_dir.glob("*.py") if not f.name.startswith("test_")}
        graph: dict[str, set[str]] = {k: set() for k in py_files}
        for stem, fpath in py_files.items():
            mod_tree = ast.parse(fpath.read_text(encoding="utf-8"))
            for n in ast.walk(mod_tree):
                if isinstance(n, ast.Import):
                    for alias in n.names:
                        target = alias.name.split(".")[-1]
                        if target in py_files and target != stem:
                            graph[stem].add(target)
                elif isinstance(n, ast.ImportFrom) and n.module:
                    target = n.module.split(".")[-1]
                    if target in py_files and target != stem:
                        graph[stem].add(target)
        seen: set[str] = set()
        stack = list(graph.get("release_train_owner_dispatch", ()))
        while stack:
            cur = stack.pop()
            self.assertNotEqual(cur, "release_train_owner_dispatch", "DAG cycle detected")
            if cur not in seen:
                seen.add(cur)
                stack.extend(graph.get(cur, ()))

    def test_eval_owner_via_cmd_reuse_vs_reject_vs_failures(self) -> None:
        sha = "a" * 40
        reused_ok = _make_approval("A", "sid-reused-ok", "APPROVE")
        fake_ra = _FakeRa(parsed=_make_approval("A", "sid-new", "APPROVE"))
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            ap, diag = pkg_od.eval_owner_via_cmd(
                eval_argv=["fake"],
                prompt="prompt-a",
                owner_id="A",
                stage="chief",
                round_num=1,
                last_good_sha=sha,
                session_db="/tmp/fake.sqlite3",
                forbidden_sessions=[],
                verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                find_verified_owner_session_fn=lambda *_a, **_k: reused_ok,
                ra_mod=fake_ra,
            )
        self.assertIs(ap, reused_ok)
        self.assertIsNone(diag)
        self.assertEqual(fake_ra.dispatched, [])
        self.assertIn("reused verified Owner A APPROVE from SQLite (sqlite_exact", stderr_buf.getvalue())

        # Non-APPROVE reused record must NOT be reused; parse failure yields phase=parse
        reused_reject = _make_approval("A", "sid-reused-rej", "REJECT")
        fake_ra_parse_fail = _FakeRa(sid="sid-parse-fail", parsed=None, parse_reason="bad_format")
        ap2, diag2 = pkg_od.eval_owner_via_cmd(
            eval_argv=["fake"],
            prompt="prompt-a",
            owner_id="A",
            stage="chief",
            round_num=2,
            last_good_sha=sha,
            session_db="/tmp/fake.sqlite3",
            forbidden_sessions=[],
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            find_verified_owner_session_fn=lambda *_a, **_k: reused_reject,
            ra_mod=fake_ra_parse_fail,
        )
        self.assertIsNone(ap2)
        self.assertEqual(diag2["phase"], "parse")
        self.assertEqual(diag2["reason"], "bad_format")
        self.assertEqual(len(fake_ra_parse_fail.dispatched), 1)

        # SQLite verify failure yields phase=sqlite_verify
        fake_ra_verify_fail = _FakeRa(sid="sid-verify-fail", parsed=_make_approval("A", "sid-verify-fail"))
        ap3, diag3 = pkg_od.eval_owner_via_cmd(
            eval_argv=["fake"],
            prompt="prompt-a",
            owner_id="A",
            stage="chief",
            round_num=3,
            last_good_sha=sha,
            session_db="/tmp/fake.sqlite3",
            forbidden_sessions=[],
            verify_owner_session_fn=lambda *_a, **_k: (False, "hash_mismatch"),
            find_verified_owner_session_fn=lambda *_a, **_k: None,
            ra_mod=fake_ra_verify_fail,
        )
        self.assertIsNone(ap3)
        self.assertEqual(diag3["phase"], "sqlite_verify")
        self.assertEqual(diag3["reason"], "hash_mismatch")

    def test_stage1_empty_and_sequential_reuse_updates_forbidden_sessions(self) -> None:
        sha = "b" * 40
        empty_res = pkg_od.dispatch_stage1_module_owners(
            owner_prompts=[],
            eval_argv=["fake"],
            round_num=1,
            last_good_sha=sha,
            session_db="/tmp/fake.sqlite3",
            base_forbidden_sessions=["base-0"],
            verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
            find_verified_owner_session_fn=lambda *_a, **_k: None,
        )
        self.assertEqual(empty_res, [])

        seen_forbidden: dict[str, list[str]] = {}
        reused_b = _make_approval("B", "sid-b-reused", "APPROVE")
        reused_c = _make_approval("C", "sid-c-reused", "APPROVE")

        def finder(_db, _sha, *, expected_owner, forbidden_sessions, **_kw):
            seen_forbidden[expected_owner] = list(forbidden_sessions)
            return reused_b if expected_owner == "B" else reused_c

        with mock.patch.object(pkg_od, "ThreadPoolExecutor", side_effect=AssertionError("pool should not spawn")):
            res = pkg_od.dispatch_stage1_module_owners(
                owner_prompts=[("B", "pb"), ("C", "pc")],
                eval_argv=["fake"],
                round_num=1,
                last_good_sha=sha,
                session_db="/tmp/fake.sqlite3",
                base_forbidden_sessions=["base-0"],
                verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                find_verified_owner_session_fn=finder,
            )
        self.assertEqual(seen_forbidden["B"], ["base-0"])
        self.assertEqual(seen_forbidden["C"], ["base-0", "sid-b-reused"])
        self.assertEqual([(oid, ap.session_id, diag) for oid, ap, diag in res], [
            ("B", "sid-b-reused", None),
            ("C", "sid-c-reused", None),
        ])

    def test_stage1_parallel_preserves_order_and_sequential_guard(self) -> None:
        sha = "c" * 40
        finish_order: list[str] = []
        c_done = threading.Event()
        lock = threading.Lock()

        def fake_dispatch(*, owner_id, **_kw):
            if owner_id == "B":
                self.assertTrue(c_done.wait(timeout=2.0), "C should finish before B to prove out-of-order completion")
            with lock:
                finish_order.append(owner_id)
            if owner_id == "C":
                c_done.set()
            return _make_approval(owner_id, f"sid-{owner_id}"), None

        with mock.patch.object(pkg_od, "_dispatch_and_verify_owner", side_effect=fake_dispatch):
            res = pkg_od.dispatch_stage1_module_owners(
                owner_prompts=[("B", "pb"), ("C", "pc"), ("D", "pd")],
                eval_argv=["fake"],
                round_num=1,
                last_good_sha=sha,
                session_db="/tmp/fake.sqlite3",
                base_forbidden_sessions=[],
                verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                find_verified_owner_session_fn=lambda *_a, **_k: None,
                owner_max_workers=3,
            )
        self.assertEqual([oid for oid, _, _ in res], ["B", "C", "D"])
        self.assertEqual(len(finish_order), 3)
        self.assertLess(finish_order.index("C"), finish_order.index("B"))

        # owner_max_workers <= 1 must stay sequential without spawning a pool
        c_done.set()
        with (
            mock.patch.object(pkg_od, "ThreadPoolExecutor", side_effect=AssertionError("pool should not spawn")),
            mock.patch.object(pkg_od, "_dispatch_and_verify_owner", side_effect=fake_dispatch),
        ):
            res_seq = pkg_od.dispatch_stage1_module_owners(
                owner_prompts=[("B", "pb"), ("C", "pc")],
                eval_argv=["fake"],
                round_num=1,
                last_good_sha=sha,
                session_db="/tmp/fake.sqlite3",
                base_forbidden_sessions=[],
                verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                find_verified_owner_session_fn=lambda *_a, **_k: None,
                owner_max_workers=1,
            )
        self.assertEqual([oid for oid, _, _ in res_seq], ["B", "C"])

    def test_stage1_parallel_exception_and_base_exception_abort_and_cancel(self) -> None:
        sha = "d" * 40
        started_c = threading.Event()
        release_c = threading.Event()
        dispatched_owners: list[str] = []
        lock = threading.Lock()

        def failing_dispatch(*, owner_id, **_kw):
            with lock:
                dispatched_owners.append(owner_id)
            if owner_id == "B":
                started_c.wait(timeout=1.0)
                raise RuntimeError("boom-b")
            if owner_id == "C":
                started_c.set()
                release_c.wait(timeout=0.2)
                return _make_approval("C", "sid-c"), None
            return _make_approval(owner_id, f"sid-{owner_id}"), None

        with mock.patch.object(pkg_od, "_dispatch_and_verify_owner", side_effect=failing_dispatch):
            with self.assertRaisesRegex(RuntimeError, "boom-b"):
                pkg_od.dispatch_stage1_module_owners(
                    owner_prompts=[("B", "pb"), ("C", "pc"), ("D", "pd")],
                    eval_argv=["fake"],
                    round_num=1,
                    last_good_sha=sha,
                    session_db="/tmp/fake.sqlite3",
                    base_forbidden_sessions=[],
                    verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                    find_verified_owner_session_fn=lambda *_a, **_k: None,
                    owner_max_workers=2,
                )
        self.assertNotIn("D", dispatched_owners)

        # Non-Exception BaseException must propagate immediately and cancel peers
        class _SyntheticBaseAbort(BaseException):
            pass

        base_started_c = threading.Event()
        base_release_c = threading.Event()
        base_dispatched: list[str] = []

        def base_abort_dispatch(*, owner_id, **_kw):
            with lock:
                base_dispatched.append(owner_id)
            if owner_id == "B":
                base_started_c.wait(timeout=1.0)
                raise _SyntheticBaseAbort("hard-stop")
            if owner_id == "C":
                base_started_c.set()
                base_release_c.wait(timeout=0.2)
            return _make_approval(owner_id, f"sid-{owner_id}"), None

        with mock.patch.object(pkg_od, "_dispatch_and_verify_owner", side_effect=base_abort_dispatch):
            with self.assertRaises(_SyntheticBaseAbort):
                pkg_od.dispatch_stage1_module_owners(
                    owner_prompts=[("B", "pb"), ("C", "pc"), ("D", "pd")],
                    eval_argv=["fake"],
                    round_num=1,
                    last_good_sha=sha,
                    session_db="/tmp/fake.sqlite3",
                    base_forbidden_sessions=[],
                    verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                    find_verified_owner_session_fn=lambda *_a, **_k: None,
                    owner_max_workers=2,
                )
        self.assertNotIn("D", base_dispatched)

        # Already-set abort_event short-circuits _run_stage1_owner_task
        ev = threading.Event()
        ev.set()
        called = []
        out = pkg_od._run_stage1_owner_task(ev, lambda **_k: called.append(1), "B", "p", "sha")
        self.assertEqual(out, (None, None))
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()
