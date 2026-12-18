"""Regression tests for replay-isolation seeding, replay order, audit and batch-cut invariants."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence
from unittest import mock

from scripts.ci import release_train_selection_replay as replay_mod
from scripts.ci._release_train_conflict_reconciliation import select_conflict_reconciliation_strategy
from scripts.ci.release_train_git_utils import (
    _extract_superseded_commit_refs,
    _isolate_convergence_conflicts,
    _matches_commit_sha,
    _replay_commit_into,
    _replay_one_commit,
)


def _cp(args: Sequence[str], rc: int, out: str = "", err: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(list(args), rc, out, err)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)


def _ok(cwd: Path, *args: str) -> str:
    proc = _git(cwd, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _commit(cwd: Path, files: Dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = cwd / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _ok(cwd, "add", "-A")
    _ok(cwd, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-m", message)
    return _ok(cwd, "rev-parse", "HEAD")


def _item(sha: str, pr_number: Any) -> Dict[str, Any]:
    return {"commit": {"sha": sha}, "pr_number": pr_number}


def _audit_events(buf: io.StringIO) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in buf.getvalue().splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    return events


class ReplayIsolationSeedingTests(unittest.TestCase):
    """E1/E3: Pass-2 must only seed ancestors from commits it actually replays, in verified order."""

    def _build(self, root: Path) -> Dict[str, Any]:
        _ok(root, "init", "-b", "main")
        _ok(root, "config", "user.name", "test")
        _ok(root, "config", "user.email", "test@local")
        main_sha = _commit(root, {"x.py": "x0\n", "p.py": "p0\n"}, "chore: base")
        _ok(root, "checkout", "-b", "release/2026-12-16")
        r0 = _commit(root, {"r0.txt": "r0\n", "x.py": "x-rel-r0\n"}, "release-only ancestor R0 (#7000)")
        # A depends on R0 and is blocked in Pass 1 (R0 never lands on main).
        a_sha = _commit(root, {"r0.txt": "r0-a\n"}, "commit A depending on R0 (#7001)")
        # S names A in its commit message, but commit-message supersedes text is not evidence (and
        # only touches x.py, so it never covers A's conflict file r0.txt anyway).
        s_sha = _commit(
            root, {"x.py": "x-rel-s\n"},
            f"chore: strip candidate (#7002)\n\nAimba-Supersedes-Commit: {a_sha}",
        )
        k1 = _commit(root, {"k1.txt": "k1\n"}, "feat: keep one (#7003)")
        _commit(root, {"x.py": "x-rel-l3\n"}, "feat: release-side follow-up (#7004)")
        k2 = _commit(root, {"k2.txt": "k2\n"}, "feat: keep two (#7005)")
        release_tip = _ok(root, "rev-parse", "HEAD")
        # Reconstruct the Pass-1 staging HEAD (A blocked => not replayed).
        _ok(root, "checkout", "-b", "staging", main_sha)
        for sha in (k1, r0, s_sha, k2):
            _ok(root, "cherry-pick", "--no-edit", sha)
        self.assertNotEqual(_git(root, "rev-parse", "HEAD").stdout.strip(), main_sha)
        return {
            "main": main_sha, "r0": r0, "a": a_sha, "s": s_sha,
            "k1": k1, "k2": k2, "release_tip": release_tip,
        }

    def _isolate(self, root: Path, scenario: Dict[str, Any], record: List[str]):
        real = lambda args: _git(root, *args)

        def run_git(args):
            argv = list(args)
            if "cherry-pick" in argv and "--abort" not in argv and "--skip" not in argv:
                record.append(argv[-1])
            return real(argv)

        replayed = [
            _item(scenario["k1"], 7003), _item(scenario["r0"], 7000),
            _item(scenario["s"], 7002), _item(scenario["k2"], 7005),
        ]
        verified = [
            _item(scenario["k1"], 7003), _item(scenario["r0"], 7000), _item(scenario["a"], 7001),
            _item(scenario["s"], 7002), _item(scenario["k2"], 7005),
        ]
        ejected = [{
            "number": 7001, "commit": scenario["a"],
            "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True,
        }]
        surviving = _isolate_convergence_conflicts(
            scenario["release_tip"], scenario["main"], False, set(), replayed, ejected, run_git,
            verified=verified,
        )
        return surviving, ejected

    def test_retry_commit_with_excluded_parent_stays_missing_ancestor_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-e1-retry-") as tmp:
            root = Path(tmp)
            scenario = self._build(root)
            surviving, ejected = self._isolate(root, scenario, [])
            self.assertIsNotNone(surviving)
            retry_ejections = [
                e for e in ejected
                if str(e.get("commit") or "") == scenario["a"]
                and e.get("reason") == "cherry_pick_blocked_by_missing_ancestor"
            ]
            # A's parent R0 was replayed in Pass 1 but isolated out of Pass 2, so A must stay a
            # missing-ancestor conflict (fail-closed) instead of borrowing R0 from a stale seed set.
            self.assertEqual(len(retry_ejections), 1, f"ejected={ejected}")
            self.assertTrue(retry_ejections[0].get("transient"))
            self.assertNotIn(scenario["a"], [i["commit"]["sha"] for i in surviving])

    def test_pass2_replay_order_follows_verified_order(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-e3-order-") as tmp:
            root = Path(tmp)
            scenario = self._build(root)
            record: List[str] = []
            self._isolate(root, scenario, record)
            # Both r0 and s conflict with release_tip on x.py and are isolated Fail-Closed;
            # only non-conflicting k1 and k2 replay in verified order.
            self.assertEqual(record, [scenario["k1"], scenario["k2"]])


class _ScriptedResetGit:
    """Fake git for the post-Pass-2 still-conflicting reset branch."""

    def __init__(self, reset_rcs: Sequence[int]) -> None:
        self.head = "1" * 40
        self.merge_tree_calls = 0
        self.reset_rcs = list(reset_rcs)
        self.reset_calls = 0

    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:1] == ["merge-tree"]:
            self.merge_tree_calls += 1
            files = ["c.py"] if self.merge_tree_calls == 1 else ["k.py"]
            return _cp(argv, 1, "<tree>\n" + "\n".join(files) + "\n")
        if argv[:1] == ["diff-tree"]:
            return _cp(argv, 0, "c.py\n" if argv[-1] == "b" * 40 else "k.py\n")
        if argv[:2] == ["reset", "--hard"]:
            rc = self.reset_rcs[self.reset_calls] if self.reset_calls < len(self.reset_rcs) else 0
            self.reset_calls += 1
            return _cp(argv, rc, "", "simulated reset failure")
        if argv[:2] == ["rev-parse", "HEAD"]:
            return _cp(argv, 0, self.head + "\n")
        if argv[:2] == ["rev-list", "--parents"]:
            return _cp(argv, 0, f"{argv[-1]} {'0' * 40}\n")
        if "cherry-pick" in argv and "--abort" not in argv:
            self.head = "2" * 40
            return _cp(argv, 0, "")
        return _cp(argv, 0, "")


class IsolationResetFailureTests(unittest.TestCase):
    def test_second_reset_failure_after_surviving_replay_fails_closed(self) -> None:
        fake = _ScriptedResetGit(reset_rcs=[0, 1])
        keep = _item("a" * 40, 7003)
        conflicting = _item("b" * 40, 7000)
        ejected: List[Dict[str, Any]] = []
        surviving = _isolate_convergence_conflicts(
            "c" * 40, "d" * 40, False, set(), [conflicting, keep], ejected, fake,
            verified=[conflicting, keep],
        )
        self.assertIsNone(surviving)
        self.assertEqual(fake.reset_calls, 2)


class _HeadAdvanceGit:
    def __init__(self, *, no_advance: Sequence[str] = ()) -> None:
        self.head = "1" * 40
        self.no_advance = set(no_advance)
        self.picks = 0

    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if argv[:2] == ["rev-parse", "HEAD"]:
            return _cp(argv, 0, self.head + "\n")
        if argv[:2] == ["rev-list", "--parents"]:
            return _cp(argv, 0, f"{argv[-1]} {'0' * 40}\n")
        if "cherry-pick" in argv and "--abort" not in argv:
            if argv[-1] not in self.no_advance:
                self.picks += 1
                self.head = f"{self.picks:040x}"
            return _cp(argv, 0, "")
        return _cp(argv, 0, "")


class _EmptyPickGit(_HeadAdvanceGit):
    def __call__(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        argv = list(args)
        if "cherry-pick" in argv and "--skip" in argv:
            return _cp(argv, 0, "")
        if "cherry-pick" in argv:
            return _cp(argv, 1, "")
        if argv[:2] == ["diff", "--name-only"]:
            return _cp(argv, 0, "")
        if argv[:3] == ["diff", "--cached", "--quiet"]:
            return _cp(argv, 0, "")
        return super().__call__(argv)


class ReplayAuditAndAncestorTests(unittest.TestCase):
    def test_replayed_ancestors_only_track_replayed_or_skipped_commits(self) -> None:
        fake = _HeadAdvanceGit(no_advance=("c" * 40,))
        ancestors: set[str] = set()
        replayed: List[Dict[str, Any]] = []
        ejected: List[Dict[str, Any]] = []
        _replay_commit_into(_item("a" * 40, 1), fake, replayed, ejected, replayed_ancestors=ancestors)
        _replay_commit_into(_item("b" * 40, 2), fake, replayed, ejected, replayed_ancestors=ancestors)
        self.assertEqual(ancestors, {"a" * 40, "b" * 40})
        # A commit that never landed (skipped_empty) is still an ancestor for its children.
        _replay_commit_into(_item("c" * 40, 3), fake, replayed, ejected, replayed_ancestors=ancestors)
        self.assertIn("c" * 40, ancestors)
        # A failed replay must not seed the ancestor set.
        _replay_commit_into({"commit": {}, "pr_number": 4}, fake, replayed, ejected,
                            replayed_ancestors=ancestors)
        self.assertEqual(ancestors, {"a" * 40, "b" * 40, "c" * 40})

    def test_head_unchanged_replay_emits_audit_event(self) -> None:
        fake = _HeadAdvanceGit(no_advance=("d" * 40,))
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            status, err = _replay_one_commit(_item("d" * 40, 9), fake)
        self.assertEqual((status, err), ("skipped_empty", None))
        events = [e for e in _audit_events(buf) if e.get("event") == "replay_skipped_empty"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["reason"], "head_unchanged")
        self.assertEqual(events[0]["commit_sha"], "d" * 40)

    def test_cherry_pick_skip_clean_emits_audit_event(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            status, err = _replay_one_commit(_item("e" * 40, 10), _EmptyPickGit())
        self.assertEqual((status, err), ("skipped_empty", None))
        events = [e for e in _audit_events(buf) if e.get("event") == "replay_skipped_empty"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["reason"], "cherry_pick_skip_clean")


class StrategyGateTests(unittest.TestCase):
    """P0-2: the merge-tree gate may never be short-circuited by supersedes text."""

    def _kwargs(self, calls: List[Any], conflict: Any):
        def merge_tree(ref, head, run_git):
            calls.append((ref, head))
            return conflict

        return dict(
            merge_tree_conflicts_fn=merge_tree,
            extract_superseded_refs_fn=lambda item, **kw: ("a" * 40,),
            matches_commit_sha_fn=lambda sha, refs, **kw: True,
        )

    def test_missing_or_empty_convergence_ref_fails_closed_before_supersedes(self) -> None:
        for ref in (None, ""):
            calls: List[Any] = []
            strategy = select_conflict_reconciliation_strategy(
                "a" * 40, {"dep.txt"}, [_item("b" * 40, 7002)], ref,
                lambda args: _cp(args, 0, ""), **self._kwargs(calls, (False, [])),
            )
            self.assertIsNone(strategy)
            self.assertEqual(calls, [])

    def test_merge_tree_gate_failure_fails_closed(self) -> None:
        calls: List[Any] = []
        strategy = select_conflict_reconciliation_strategy(
            "a" * 40, {"dep.txt"}, [_item("b" * 40, 7002)], "refs/heads/release",
            lambda args: _cp(args, 0, ""), **self._kwargs(calls, (None, [])),
        )
        self.assertIsNone(strategy)
        self.assertEqual(calls, [("refs/heads/release", "HEAD")])

    def test_merge_tree_gate_pass_allows_supersedes_ours(self) -> None:
        calls: List[Any] = []
        strategy = select_conflict_reconciliation_strategy(
            "a" * 40, {"dep.txt"}, [_item("b" * 40, 7002)], "refs/heads/release",
            lambda args: _cp(args, 0, ""), **self._kwargs(calls, (False, [])),
        )
        self.assertEqual(strategy, "ours")
        self.assertEqual(len(calls), 1)


class _StubGH:
    def __init__(self) -> None:
        self.runs: List[List[str]] = []

    def _run(self, args, *, cwd=None, **kwargs):  # noqa: ANN001 - test stub
        self.runs.append(list(args))
        if list(args)[:4] == ["git", "rev-list", "--first-parent", "--count"]:
            return "2\n"
        return ""


class BatchCutAncestryTests(unittest.TestCase):
    """P1-F: a recomputed cut must be a main descendant or be dropped (no bridge)."""

    RAW = [f"{i:040x}" for i in range(1, 6)]

    def _run(self, effective_max: int, bridge_expanded: bool, bridges: Sequence[str]) -> Any:
        script = [([0], [1]), ([0, 2], [1]), ([0, 2], [1, 3, 4])]
        calls: List[List[str]] = []

        def run_audit(commit_shas, tail_shas=None):
            index = min(len(calls), len(script) - 1)
            verified_idx, unverified_idx = script[index]
            calls.append(list(commit_shas))
            verified = [_item(commit_shas[i], i + 1) for i in verified_idx if i < len(commit_shas)]
            unverified = [
                {**_item(commit_shas[i], 100 + i), "reason": "evidence"}
                for i in unverified_idx if i < len(commit_shas)
            ]
            return verified, unverified

        batch_state: Dict[str, Any] = {}
        gh = _StubGH()
        with mock.patch.object(replay_mod, "_git_is_ancestor", return_value=False):
            result = replay_mod._audit_with_isolation_slot_budget(
                gh, "/tmp/unused", "f" * 40, self.RAW, set(),
                effective_max=effective_max, bridge_expanded=bridge_expanded,
                isolate_unverified=True,
                get_subject=lambda sha: "",
                get_pr_meta=lambda pr: {},
                resolve_pr_num=lambda sha: None,
                is_bridge=lambda sha: sha in set(bridges),
                batch_state=batch_state,
                run_audit_fn=run_audit,
            )
        return result, batch_state, gh

    def test_non_descendant_cut_beyond_cap_is_dropped_without_bridge(self) -> None:
        for bridge_expanded in (False, True):
            (commit_shas, partial, cut, _verified, _unverified), state, _gh = self._run(
                effective_max=2, bridge_expanded=bridge_expanded, bridges=(),
            )
            self.assertIsNone(cut)
            self.assertTrue(partial)
            self.assertNotIn("cut_expansion", state)
            self.assertFalse(state["full_branch_fast_forward"])

    def test_structural_skips_within_cap_allow_full_branch_fast_forward(self) -> None:
        bridges = (self.RAW[1], self.RAW[3], self.RAW[4])
        for bridge_expanded in (False, True):
            (commit_shas, partial, cut, _verified, _unverified), state, _gh = self._run(
                effective_max=2, bridge_expanded=bridge_expanded, bridges=bridges,
            )
            self.assertIsNone(cut)
            self.assertFalse(partial)
            self.assertEqual(commit_shas, [self.RAW[0], self.RAW[2]])
            self.assertNotIn("cut_expansion", state)
            self.assertTrue(state["full_branch_fast_forward"])


class IsolationFailureCleanupTests(unittest.TestCase):
    """P2: a Pass-2 replay exception must not leave a half-isolated HEAD or ejection ledger."""

    def test_pass2_failure_restores_base_head_and_ejection_ledger(self) -> None:
        from scripts.ci import release_train_git_utils as rtgu

        with tempfile.TemporaryDirectory(prefix="art-iso-fail-") as tmp:
            root = Path(tmp)
            _ok(root, "init", "-b", "main")
            _ok(root, "config", "user.name", "test")
            _ok(root, "config", "user.email", "test@local")
            base = _commit(root, {"x.txt": "base\n"}, "chore: base")
            _ok(root, "checkout", "-b", "release/2026-12-16")
            c_sha = _commit(root, {"c.txt": "c\n"}, "feat: C (#801)")
            a_sha = _commit(root, {"a.txt": "a\n"}, "feat: A (#802)")
            bad_sha = _commit(root, {"x.txt": "bad\n"}, "feat: bad (#803)")
            tip = _commit(root, {"x.txt": "release-followup\n"}, "rel: followup (#999)")
            _ok(root, "checkout", "-b", "staging", base)
            for sha in (c_sha, a_sha, bad_sha):
                _ok(root, "cherry-pick", "-x", "--no-edit", sha)
            ejected = [{
                "number": 809, "commit": "9" * 40,
                "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True,
            }]
            replayed = [_item(c_sha, 801), _item(a_sha, 802), _item(bad_sha, 803)]
            run_git = lambda args: _git(root, *args)
            real_replay = rtgu._replay_commit_into
            calls: List[str] = []

            def flaky_replay(item, git_fn, target_list, ejected_list, **kwargs):
                if calls:
                    raise RuntimeError("simulated Pass 2 replay failure")
                calls.append(rtgu._item_commit_sha(item))
                return real_replay(item, git_fn, target_list, ejected_list, **kwargs)

            with mock.patch.object(rtgu, "_replay_commit_into", side_effect=flaky_replay):
                with self.assertRaises(RuntimeError):
                    _isolate_convergence_conflicts(
                        tip, base, False, set(), replayed, ejected, run_git,
                        verified=[_item(c_sha, 801), _item(a_sha, 802), _item(bad_sha, 803)],
                    )
            # The first Pass-2 commit really advanced HEAD before the failure.
            self.assertEqual(calls, [c_sha])
            self.assertEqual(_ok(root, "rev-parse", "HEAD"), base)
            self.assertEqual(_git(root, "status", "--porcelain").stdout.strip(), "")
            self.assertEqual(ejected, [{
                "number": 809, "commit": "9" * 40,
                "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True,
            }])


if __name__ == "__main__":
    unittest.main()
