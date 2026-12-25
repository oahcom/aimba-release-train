"""Regression tests for Issue #477 Plan Z (unified streaming wave top-up & shared replay pass)."""
from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import scripts.ci.release_train_integration as rti
from scripts.ci._release_train_batch_floor import (
    REASON_EXHAUSTED_WITH_BLOCKERS,
    count_net_effective_issues,
    evaluate_batch_floor,
)
from scripts.ci._release_train_conflict_reconciliation import partition_convergence_conflicts
from scripts.ci._release_train_issue_bundle import build_unified_atomic_units
from scripts.ci.release_train_git_utils import replay_verified_commits
from scripts.ci.release_train_selection_replay import (
    _initialize_and_top_up_staging_branch,
    _stream_top_up_waves,
)

REPO = "oahcom/AiMemoryBrainArchitecture"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=str(repo), capture_output=True, text=True, check=False)


def _ok(repo: Path, *args: str) -> str:
    proc = _git(repo, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(repo: Path) -> None:
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.email", "ci@example.com")
    _ok(repo, "config", "user.name", "CI Bot")


def _commit(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "--allow-empty", "-m", message)
    return _ok(repo, "rev-parse", "HEAD")


def _verified_item(
    sha: str,
    pr_number: int,
    *,
    issues: Optional[List[int]] = None,
    body: str = "",
) -> Dict[str, Any]:
    closing = [{"number": n, "repository": {"nameWithOwner": REPO}} for n in (issues or ())]
    body_text = body or "".join(f"Closes #{n}\n" for n in (issues or ()))
    ev: Dict[str, Any] = {
        "verified_head_sha": sha,
        "verified_via": "ci_gate",
        "verified_pr_body_sha256": hashlib.sha256(body_text.encode("utf-8")).hexdigest(),
    }
    return {
        "commit": {"sha": sha},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "mergedAt": "2026-12-25T00:00:00Z",
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "labels": [],
            "body": body_text,
            "closingIssuesReferences": closing,
        },
        "review_evidence": ev,
    }


class TestIssue477PlanZRegressions(unittest.TestCase):
    """End-to-end real-git regression coverage for all 5 Issue #477 defects + wave_landed isolation."""

    def test_defect_1_same_issue_commits_top_up_to_full_effective_max_issues(self) -> None:
        """Defect #1: prefix has 4 commits for 1 Issue (#100) + 2 unscanned commits for Issues #101/#102."""
        with tempfile.TemporaryDirectory(prefix="art-477-d1-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c1 = _commit(repo, {"a1.txt": "1\n"}, "feat: i100-1 (#101)")
            c2 = _commit(repo, {"a2.txt": "2\n"}, "feat: i100-2 (#102)")
            c3 = _commit(repo, {"a3.txt": "3\n"}, "feat: i100-3 (#103)")
            c4 = _commit(repo, {"a4.txt": "4\n"}, "feat: i100-4 (#104)")
            c5 = _commit(repo, {"b1.txt": "5\n"}, "feat: i101 (#105)")
            c6 = _commit(repo, {"c1.txt": "6\n"}, "feat: i102 (#106)")
            _ok(repo, "checkout", "main")

            items = {
                c1: _verified_item(c1, 101, issues=[100]),
                c2: _verified_item(c2, 102, issues=[100]),
                c3: _verified_item(c3, 103, issues=[100]),
                c4: _verified_item(c4, 104, issues=[100]),
                c5: _verified_item(c5, 105, issues=[101]),
                c6: _verified_item(c6, 106, issues=[102]),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            batch_state: Dict[str, Any] = {}
            _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-25", "staging/477-d1",
                "refs/heads/release/2026-12-25",
                cut_sha=c4, partial_batch=True,
                raw_commit_shas=[base, c1, c2, c3, c4, c5, c6],
                already_replayed_shas={base},
                commit_shas=[c1, c2, c3, c4], commit_shas_count=4,
                verified_integrated=[items[c1], items[c2], items[c3], items[c4]],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=3, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual(replay_ej, [])
            self.assertEqual(count_net_effective_issues(replayed), 3)
            self.assertEqual([it["pr_number"] for it in replayed], [101, 102, 103, 104, 105, 106])

    def test_defect_2_and_2b_drains_cap_deferred_then_streams_pending_and_clears_prefix_truncated(self) -> None:
        """Defects #2 & #2b: conflicting cap_deferred drains -> streams pending[cursor:] -> clears prefix_truncated."""
        with tempfile.TemporaryDirectory(prefix="art-477-d2-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c_bad1 = _commit(repo, {"shared.txt": "rel-1\n"}, "feat: conflict 1 (#201)")
            c_bad2 = _commit(repo, {"shared.txt": "rel-2\n"}, "feat: conflict 2 (#202)")
            c_bad3 = _commit(repo, {"shared.txt": "rel-3\n"}, "feat: conflict 3 (#203)")
            c_clean = _commit(repo, {"clean.txt": "ok\n"}, "feat: unscanned clean (#204)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "main hotfix")

            items = {
                c_bad1: _verified_item(c_bad1, 201, issues=[2001]),
                c_bad2: _verified_item(c_bad2, 202, issues=[2002]),
                c_bad3: _verified_item(c_bad3, 203, issues=[2003]),
                c_clean: _verified_item(c_clean, 204, issues=[2004]),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            batch_state: Dict[str, Any] = {"prefix_truncated": True, "partial_batch": True}
            _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-25", "staging/477-d2",
                "refs/heads/release/2026-12-25",
                cut_sha=c_bad3, partial_batch=True,
                raw_commit_shas=[base, c_bad1, c_bad2, c_bad3, c_clean],
                already_replayed_shas={base},
                commit_shas=[c_bad1, c_bad2, c_bad3], commit_shas_count=3,
                verified_integrated=[items[c_bad1], items[c_bad2], items[c_bad3]],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            # Defect #2: drained cap_deferred [c_bad3] AND continued into pending[cursor:] to land c_clean!
            self.assertEqual([it["pr_number"] for it in replayed], [204])
            self.assertEqual({e["commit"] for e in replay_ej}, {c_bad1, c_bad2, c_bad3})
            # Defect #2b: prefix_truncated is False while partial_batch is True -> exhausted_with_blockers unblocks floor!
            self.assertIs(batch_state.get("prefix_truncated"), False)
            self.assertIs(batch_state.get("partial_batch"), True)
            decision = evaluate_batch_floor(
                effective_max_commits=30,
                effective_min_commits=30,
                integrated_prs=replayed,
                open_pr_count_on_today_branch=0,
                has_unscanned_commits=bool(batch_state.get("prefix_truncated")),
                ejected_commits=replay_ej,
            )
            self.assertTrue(decision.allow_promotion)
            self.assertEqual(decision.reason, REASON_EXHAUSTED_WITH_BLOCKERS)

    def test_defect_3a_combined_bundle_closure_and_pass2_shared_replay_parity(self) -> None:
        """Defect #3a: conflicting combined bundle isolates all members together while clean combined bundle survives Pass 2."""
        with tempfile.TemporaryDirectory(prefix="art-477-d3a-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"conflict.txt": "v0\n", "shared_b1.txt": "s0\n", "ok_shared.txt": "s0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            # Bundle 1 (Issue 301): A conflicts with main on shared_b1.txt AND touches conflict.txt;
            # B resolves shared_b1.txt back to main + adds clean_b.txt (never touches conflict.txt).
            # Pass 1 combines (A, B) into 1 combined commit; merge-back conflicts on conflict.txt -> BOTH 301 & 302 isolate!
            a1 = _commit(repo, {"shared_b1.txt": "a1\n", "conflict.txt": "a1\n"}, "feat: b1 part A (#301)")
            b1 = _commit(repo, {"shared_b1.txt": "main-b1\n", "clean_b.txt": "b1\n"}, "feat: b1 part B (#302)")
            # Bundle 2 (Issue 302): C conflicts on main (ok_shared.txt), D cancels conflict -> combined C+D applies cleanly!
            c2 = _commit(repo, {"ok_shared.txt": "c2\n", "from_c2.txt": "c2\n"}, "feat: b2 part C (#303)")
            d2 = _commit(repo, {"ok_shared.txt": "main-s1\n", "from_d2.txt": "d2\n"}, "feat: b2 part D (#304)")
            # Tail commit on release touches conflict.txt -> causes incremental merge-back conflict with Bundle 1 (a1)
            _commit(repo, {"conflict.txt": "tail-v2\n"}, "feat: tail on conflict.txt (#305)")
            release_head = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared_b1.txt": "main-b1\n", "ok_shared.txt": "main-s1\n"}, "main hotfix")
            _ok(repo, "checkout", "-b", "staging/477-d3a", main_sha)

            v_a1 = _verified_item(a1, 301, issues=[3001])
            v_b1 = _verified_item(b1, 302, issues=[3001])
            v_c2 = _verified_item(c2, 303, issues=[3002])
            v_d2 = _verified_item(d2, 304, issues=[3002])
            bundled, deferred = build_unified_atomic_units([v_a1, v_b1, v_c2, v_d2], [], REPO)
            self.assertEqual(deferred, [])
            run_git = lambda args: _git(repo, *args)

            # Directly verify partition_convergence_conflicts closes over combined_bundle_anchor_sha
            replayed_mock = [
                {**v_a1, "combined_bundle_replay": True, "combined_bundle_anchor_sha": a1, "replayed_sha": "1" * 40},
                {**v_b1, "combined_bundle_replay": True, "combined_bundle_anchor_sha": a1, "replayed_sha": "1" * 40},
                {**v_c2, "combined_bundle_replay": True, "combined_bundle_anchor_sha": c2, "replayed_sha": "2" * 40},
                {**v_d2, "combined_bundle_replay": True, "combined_bundle_anchor_sha": c2, "replayed_sha": "2" * 40},
            ]
            # Only a1 touches conflict.txt; b1 does NOT touch conflict.txt if we mock conflict_set={"clean_b.txt"}
            conf, keep = partition_convergence_conflicts(replayed_mock, {"clean_b.txt"}, run_git)
            self.assertEqual([it["pr_number"] for it in conf], [301, 302])
            self.assertEqual([it["pr_number"] for it in keep], [303, 304])

            # Real git Pass 1 + Pass 2 via replay_verified_commits: Bundle 2 (303, 304) survives Pass 2 intact!
            replayed, ejected = replay_verified_commits(bundled, run_git, convergence_ref=release_head)
            self.assertEqual([it["pr_number"] for it in replayed], [303, 304])
            self.assertEqual({e["number"] for e in ejected}, {301, 302})
            self.assertTrue((repo / "from_c2.txt").exists())
            self.assertTrue((repo / "from_d2.txt").exists())
            self.assertFalse((repo / "clean_b.txt").exists())

    def test_defect_3b_consecutive_empty_cancel_bundles_same_head_sha_isolated_by_anchor(self) -> None:
        """Defect #3b: two consecutive combined_empty_cancel=True bundles sharing head_sha stay distinct via anchor."""
        with tempfile.TemporaryDirectory(prefix="art-477-d3b-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"f1.txt": "0\n", "f2.txt": "0\n"}, "base")
            c1 = _commit(repo, {"f1.txt": "1\n"}, "b1-a")
            c2 = _commit(repo, {"f1.txt": "0\n"}, "b1-b")
            c3 = _commit(repo, {"f2.txt": "1\n"}, "b2-a")
            c4 = _commit(repo, {"f2.txt": "0\n"}, "b2-b")
            run_git = lambda args: _git(repo, *args)

            same_head = base
            replayed = [
                {"pr_number": 401, "commit": {"sha": c1}, "combined_bundle_replay": True, "combined_empty_cancel": True, "combined_bundle_anchor_sha": c1, "replayed_sha": same_head},
                {"pr_number": 402, "commit": {"sha": c2}, "combined_bundle_replay": True, "combined_empty_cancel": True, "combined_bundle_anchor_sha": c1, "replayed_sha": same_head},
                {"pr_number": 403, "commit": {"sha": c3}, "combined_bundle_replay": True, "combined_empty_cancel": True, "combined_bundle_anchor_sha": c3, "replayed_sha": same_head},
                {"pr_number": 404, "commit": {"sha": c4}, "combined_bundle_replay": True, "combined_empty_cancel": True, "combined_bundle_anchor_sha": c3, "replayed_sha": same_head},
            ]
            conf, keep = partition_convergence_conflicts(replayed, {"f1.txt"}, run_git)
            self.assertEqual([it["pr_number"] for it in conf], [401, 402])
            self.assertEqual([it["pr_number"] for it in keep], [403, 404])

    def test_defect_4_tail_pull_avoids_stale_cut_sha_and_clean_prefix_keeps_cut_sha(self) -> None:
        """Defect #4 + #475 guardrail #5: tail-pull falls back to integration_ref; clean prefix preserves cut_sha."""
        with tempfile.TemporaryDirectory(prefix="art-477-d4-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "v0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c1 = _commit(repo, {"shared.txt": "v1\n"}, "feat: issue 500 part 1 (#501)")
            c2 = _commit(repo, {"other.txt": "o1\n"}, "feat: independent (#502)")
            c3 = _commit(repo, {"shared.txt": "v2\n"}, "feat: issue 500 part 2 (#503)")
            _ok(repo, "checkout", "main")

            items = {
                c1: _verified_item(c1, 501, issues=[500]),
                c2: _verified_item(c2, 502, issues=[501]),
                c3: _verified_item(c3, 503, issues=[500]),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            # (a) Prefix is [c1, c2] with cut_sha=c2; prepare pulls c3 (tail same-issue sibling for #500)!
            # Against stale cut_sha=c2, c1+c3 (shared.txt=v2) would conflict with c2 (shared.txt=v1);
            # falling back to integration_ref (c3) lets [c1, c2, c3] replay cleanly with 0 ejections!
            conv_out: List[str] = []
            _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-25", "staging/477-d4a",
                "refs/heads/release/2026-12-25",
                cut_sha=c2, partial_batch=True,
                raw_commit_shas=[base, c1, c2, c3],
                already_replayed_shas={base},
                commit_shas=[c1, c2], commit_shas_count=2,
                verified_integrated=[items[c1], items[c2]],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state={},
                run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
                convergence_ref_out=conv_out,
            )
            self.assertEqual(replay_ej, [])
            self.assertEqual([it["pr_number"] for it in replayed], [501, 502, 503])
            self.assertEqual(conv_out, [])

            # (b) Clean contiguous prefix [c2] (no tail pull, only c2 after c1 already replayed) preserves cut_sha!
            conv_out_clean: List[str] = []
            _base2, replayed2, replay_ej2 = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-25", "staging/477-d4b",
                "refs/heads/release/2026-12-25",
                cut_sha=c2, partial_batch=True,
                raw_commit_shas=[base, c1, c2, c3],
                already_replayed_shas={base, c1},
                commit_shas=[c2], commit_shas_count=1,
                verified_integrated=[items[c2]],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True,
                ejected=[], batch_state={},
                run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
                convergence_ref_out=conv_out_clean,
            )
            self.assertEqual(replay_ej2, [])
            self.assertEqual([it["pr_number"] for it in replayed2], [502])
            self.assertEqual(conv_out_clean, [c2])

    def test_wave_k_isolated_wave_landed_preserves_wave_0_landed_shas(self) -> None:
        """Wave k triggering _isolate_convergence_conflicts must NOT wipe Wave 0 landed_shas."""
        with tempfile.TemporaryDirectory(prefix="art-477-landed-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "v0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c0 = _commit(repo, {"w0.txt": "w0\n"}, "feat: wave0 clean (#601)")
            c1 = _commit(repo, {"shared.txt": "v1\n"}, "feat: wave1 merge-back conflict (#602)")
            c2 = _commit(repo, {"w1_ok.txt": "ok\n"}, "feat: wave1 clean (#603)")
            _commit(repo, {"shared.txt": "v2\n"}, "feat: release tail touching shared.txt (#604)")
            release_head = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "staging/477-landed", base)
            run_git = lambda args: _git(repo, *args)
            replayed, _ = replay_verified_commits([_verified_item(c0, 601, issues=[6001])], run_git)
            landed_shas = {c0.lower()}
            items = {
                c1: _verified_item(c1, 602, issues=[6002]),
                c2: _verified_item(c2, 603, issues=[6003]),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            replay_ej: List[Dict[str, Any]] = []
            _head, _ver, streamed = _stream_top_up_waves(
                "staging/477-landed", base, _ok(repo, "rev-parse", "HEAD"),
                [c0, c1, c2], set(), 1, list(replayed), [], [], replayed, replay_ej, [], landed_shas, {},
                effective_max=2, convergence_ref=release_head, isolate_unverified=True, ejected=[],
                prior_blocking_pool=(),
                run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                run_git=run_git, init_kwargs={"landed_shas_out": landed_shas}, batch_state={},
                is_bridge=None, tmpdir=str(repo), repo_name=REPO,
                get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertTrue(streamed)
            self.assertEqual([it["pr_number"] for it in replayed], [601, 603])
            self.assertIn(c0.lower(), landed_shas)
            self.assertIn(c2.lower(), landed_shas)


    def test_zero_progress_wave_breaks_loop_and_legacy_env_warns(self) -> None:
        """A wave that makes no progress must terminate (circuit breaker); removed env var warns."""
        import io
        import os
        from contextlib import redirect_stderr
        from unittest import mock
        import scripts.ci.release_train_selection_replay as srp
        calls: List[int] = []

        def _stuck(ctx, pending, cursor, carry_over, *a, **k):
            calls.append(1)
            if len(calls) > 5:
                raise AssertionError("zero-progress loop did not terminate")
            return [], cursor, False, False, False, False

        buf = io.StringIO()
        with mock.patch.object(srp, "_pull_next_stream_wave", _stuck), \
                mock.patch.dict(os.environ, {"AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS": "3"}), \
                redirect_stderr(buf):
            head, ver, streamed = _stream_top_up_waves(
                "s", "m", "head", ["a1", "b2"], set(), 0, [], [], [], [], [], [], set(), {},
                effective_max=2, convergence_ref="r", isolate_unverified=False, ejected=[],
                prior_blocking_pool=(), run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=lambda *a, **k: None, run_git=lambda a: None,
                init_kwargs={}, batch_state={}, is_bridge=None, tmpdir=".", repo_name=REPO,
                get_pr_meta=None, resolve_pr_num=None,
            )
        self.assertEqual(len(calls), 1)
        self.assertFalse(streamed)
        self.assertIn("AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
