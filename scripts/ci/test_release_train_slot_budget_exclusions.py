"""Minimal regression tests for max_commits slot-budget exclusions and scan bounds."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import _release_train_integration_sync as rtis
import release_train_common as rtc
import release_train_selection_replay as rtsr


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()


class _FakeGH:
    def _run(self, cmd: Sequence[str], cwd: str | None = None) -> str:
        return subprocess.run(list(cmd), cwd=cwd, capture_output=True, text=True, check=True).stdout


def _mk_verified(sha: str, pr_num: int) -> Dict[str, Any]:
    return {"commit": {"sha": sha}, "pr_number": pr_num, "pr_meta": {"number": pr_num, "headRefOid": sha, "mergeCommit": {"oid": sha}, "title": f"PR #{pr_num}", "createdAt": "2026-12-19T00:00:00Z", "labels": [], "statusCheckRollup": [], "comments": [], "body": "", "closingIssuesReferences": []}}


def _audit(pending: Sequence[str], max_n: int, *, isolate: bool, run_audit_fn: Any) -> Any:
    class _GH:
        def _run(self, cmd: Sequence[str], cwd: str | None = None) -> str:
            return str(list(pending).index(cmd[-1].split("..")[-1]) + 1) if "rev-list" in cmd else ""
    with mock.patch.object(rtsr, "_git_is_ancestor", return_value=True):
        return rtsr._audit_with_isolation_slot_budget(
            _GH(), ".", "0" * 40, pending, set(),
            effective_max=max_n, bridge_expanded=False, isolate_unverified=isolate,
            get_subject=lambda s: s, get_pr_meta=lambda _n: None,
            resolve_pr_num=lambda _s: None, is_bridge=lambda _s: False,
            batch_state={}, run_audit_fn=run_audit_fn,
        )


class TestSlotBudgetExclusions(unittest.TestCase):
    def test_excluded_prefix_and_non_isolated_early_stop_after_skip(self) -> None:
        excluded = [f"e{i}" for i in range(4)]
        valid = [f"v{i}" for i in range(3)]
        def run_excl(batch: Sequence[str], *, tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            _ = tail_shas
            return (
                [{"commit": {"sha": s}, "pr_number": 100 + i} for i, s in enumerate(batch) if s in valid],
                [{"commit": {"sha": s}, "structural_skip": i < 2, "blocked_attestor": i >= 2} for i, s in enumerate(batch) if s in excluded],
            )
        out = _audit(excluded + valid, 3, isolate=False, run_audit_fn=run_excl)
        self.assertEqual([r["commit"]["sha"] for r in out[3]], valid)
        # P1-1: skipped_in_audit followed by a real unverified commit must break immediately when isolate_unverified=False
        calls: List[int] = []
        def run_p11(batch: Sequence[str], *, tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            _ = tail_shas
            calls.append(len(batch))
            return ([{"commit": {"sha": s}, "pr_number": 200} for s in batch if s.startswith("ok")], [{"commit": {"sha": s}, "reason": "unverified"} for s in batch if s == "bad1"])
        _audit(["skip0", "bad1", "ok2", "ok3", "ok4"], 2, isolate=False, run_audit_fn=run_p11)
        self.assertEqual(calls, [2, 4])  # stopped on bad1; ok4 never scanned

    def test_max_isolation_scan_env_caps_expansion_and_ignores_invalid(self) -> None:
        # P1-2: RELEASE_TRAIN_MAX_ISOLATION_SCAN bounds scanning; invalid values fall back cleanly
        pending = [f"x{i}" for i in range(40)] + ["ok1", "ok2"]
        seen: List[int] = []
        def run_audit(batch: Sequence[str], *, tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            _ = tail_shas
            seen.append(len(batch))
            return [], [{"commit": {"sha": s}, "structural_skip": True} for s in batch]
        with mock.patch.dict(os.environ, {"RELEASE_TRAIN_MAX_ISOLATION_SCAN": "6"}):
            _audit(pending, 2, isolate=True, run_audit_fn=run_audit)
        self.assertEqual(max(seen), 6)
        seen.clear()
        with mock.patch.dict(os.environ, {"RELEASE_TRAIN_MAX_ISOLATION_SCAN": "bad"}):
            _audit(pending, 2, isolate=True, run_audit_fn=run_audit)
        self.assertEqual(max(seen), len(pending))

    def test_verify_pr_evidence_cache_deduplicates_by_pr_and_head(self) -> None:
        cache, calls = rtc.IntegrationLookupCache(), 0
        def verifier(meta: Any) -> Tuple[bool, str]:
            nonlocal calls
            calls += 1
            return True, f"ok:{meta['headRefOid']}"
        m1 = {"number": 42, "headRefOid": "abc123"}
        self.assertEqual(cache.verify_pr_evidence(m1, verifier), (True, "ok:abc123"))
        self.assertEqual(cache.verify_pr_evidence(m1, verifier), (True, "ok:abc123"))
        self.assertEqual(cache.verify_pr_evidence({"number": 42, "headRefOid": "def456"}, verifier), (True, "ok:def456"))
        self.assertEqual(calls, 2)

    def test_replay_skipped_empty_triggers_top_up_with_zero_ejections(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-slot-empty-") as td:
            work = Path(td)
            _git(work, "init", "-b", "main")
            _git(work, "config", "user.name", "tester"); _git(work, "config", "user.email", "tester@example.com")
            (work / "shared.txt").write_text("same\n", encoding="utf-8"); _git(work, "add", "shared.txt"); _git(work, "commit", "-m", "chore: init")
            _git(work, "checkout", "-b", "release/2026-12-19")
            (work / "bare.txt").write_text("bare\n", encoding="utf-8"); _git(work, "add", "bare.txt"); _git(work, "commit", "-m", "bare"); c_bare = _git(work, "rev-parse", "HEAD")
            (work / "shared.txt").write_text("empty\n", encoding="utf-8"); _git(work, "add", "shared.txt"); _git(work, "commit", "-m", "empty (#301)"); c_empty = _git(work, "rev-parse", "HEAD")
            (work / "a.txt").write_text("a\n", encoding="utf-8"); _git(work, "add", "a.txt"); _git(work, "commit", "-m", "a (#302)"); c_a = _git(work, "rev-parse", "HEAD")
            (work / "b.txt").write_text("b\n", encoding="utf-8"); _git(work, "add", "b.txt"); _git(work, "commit", "-m", "b (#303)"); c_b = _git(work, "rev-parse", "HEAD")
            _git(work, "update-ref", "refs/remotes/origin/release/2026-12-19", c_b)
            _git(work, "checkout", "main"); (work / "shared.txt").write_text("empty\n", encoding="utf-8"); _git(work, "add", "shared.txt"); _git(work, "commit", "-m", "already on main"); main_sha = _git(work, "rev-parse", "HEAD")
            pr_by_sha = {c_empty: 301, c_a: 302, c_b: 303}
            run_audit = lambda batch, tail_shas=(): ([_mk_verified(s, pr_by_sha[s]) for s in batch if s in pr_by_sha], [{"commit": {"sha": s}, "pr_number": None, "confirmed_bare_commit": True} for s in batch if s == c_bare])
            isolated = [{"commit": {"sha": c_bare}, "pr_number": None, "confirmed_bare_commit": True}]
            _, replayed, replay_ejections = rtsr._initialize_and_top_up_staging_branch(
                _FakeGH(), str(work), main_sha, "release/2026-12-19", "release-staging", "refs/remotes/origin/release/2026-12-19",
                cut_sha=None, partial_batch=True, raw_commit_shas=[c_bare, c_empty, c_a, c_b], already_replayed_shas=set(),
                commit_shas=[c_bare, c_empty], commit_shas_count=2, verified_integrated=[_mk_verified(c_empty, 301)],
                unverified_integrated=isolated, isolated_unverified=isolated, effective_max=2, isolate_unverified=True,
                ejected=[], batch_state={"partial_batch": True, "selected_commits": 2}, run_audit_fn=run_audit,
                initialize_staging_branch_fn=rtis.initialize_staging_branch, eject_replay_failures_fn=lambda *_a, **_kw: None,
                is_bridge=lambda _s: False, resolve_pr_num=lambda s: pr_by_sha.get(s),
            )
            self.assertEqual(replay_ejections, [])
            self.assertEqual([r["pr_number"] for r in replayed], [302, 303])


if __name__ == "__main__":
    unittest.main()
