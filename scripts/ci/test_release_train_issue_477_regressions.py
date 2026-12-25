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
import scripts.ci._release_train_integration_sync as rtis
from scripts.ci._release_train_batch_floor import (
    DEFAULT_MAX_STREAM_WAVES,
    MAX_MAX_STREAM_WAVES,
    MAX_STREAM_WAVES_ENV_VAR,
    REASON_EXHAUSTED_WITH_BLOCKERS,
    count_net_effective_issues,
    evaluate_batch_floor,
    extend_unique_blocking_pool,
    extend_unique_ejections,
    resolve_max_stream_waves,
)
from scripts.ci._release_train_conflict_reconciliation import partition_convergence_conflicts
from scripts.ci._release_train_issue_bundle import build_unified_atomic_units
from scripts.ci.release_train_git_utils import replay_verified_commits
from scripts.ci.release_train_selection_replay import (
    _initialize_and_top_up_staging_branch,
    _resolve_wave0_convergence_cut,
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
    supersedes: Optional[List[str]] = None,
    combine_with: Optional[List[str]] = None,
    merged_at: str = "2026-12-25T00:00:00Z",
) -> Dict[str, Any]:
    closing = [{"number": n, "repository": {"nameWithOwner": REPO}} for n in (issues or ())]
    body_text = body or "".join(f"Closes #{n}\n" for n in (issues or ()))
    ev: Dict[str, Any] = {
        "verified_head_sha": sha,
        "verified_via": "ci_gate",
        "verified_pr_body_sha256": hashlib.sha256(body_text.encode("utf-8")).hexdigest(),
    }
    if supersedes is not None:
        ev["supersedes_commits"] = list(supersedes)
    if combine_with is not None:
        ev["combine_with_commits"] = list(combine_with)
    return {
        "commit": {"sha": sha},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "createdAt": merged_at,
            "mergedAt": merged_at,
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
        """Defect #3b: real-git two consecutive combined_empty_cancel=True bundles sharing head_sha stay distinct."""
        with tempfile.TemporaryDirectory(prefix="art-477-d3b-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n", "f1.txt": "0\n", "f2.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c1 = _commit(repo, {"shared.txt": "b1\n", "f1.txt": "1\n"}, "feat: b1-a (#401)")
            _ok(repo, "revert", "--no-edit", c1)
            c2 = _ok(repo, "rev-parse", "HEAD")
            c3 = _commit(repo, {"shared.txt": "b2\n", "f2.txt": "1\n"}, "feat: b2-a (#403)")
            _ok(repo, "revert", "--no-edit", c3)
            c4 = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "main")
            head_before = _commit(repo, {"shared.txt": "main-line\n"}, "fix: main line")
            run_git = lambda args: _git(repo, *args)

            v1 = _verified_item(c1, 401, issues=[4001])
            v2 = _verified_item(
                c2, 402, issues=[4001],
                body=f"Revert b1-a\nCloses #4001\n<!-- aimba-combine-with-commit: {c1} -->\n",
                combine_with=[c1],
            )
            v3 = _verified_item(c3, 403, issues=[4002])
            v4 = _verified_item(
                c4, 404, issues=[4002],
                body=f"Revert b2-a\nCloses #4002\n<!-- aimba-combine-with-commit: {c3} -->\n",
                combine_with=[c3],
            )
            replayed, ejected = replay_verified_commits([v1, v2, v3, v4], run_git)
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 4)
            self.assertTrue(all(r.get("combined_empty_cancel") is True for r in replayed))
            self.assertTrue(all(r.get("replayed_sha") == head_before for r in replayed))
            self.assertEqual(replayed[0].get("combined_bundle_anchor_sha"), c1)
            self.assertEqual(replayed[1].get("combined_bundle_anchor_sha"), c1)
            self.assertEqual(replayed[2].get("combined_bundle_anchor_sha"), c3)
            self.assertEqual(replayed[3].get("combined_bundle_anchor_sha"), c3)
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), head_before)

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
        calls: List[int] = []

        def _stuck(ctx, st, pending, cursor, *a, **k):
            calls.append(1)
            if len(calls) > 5:
                raise AssertionError("zero-progress loop did not terminate")
            return [], cursor, False, False, False

        buf = io.StringIO()
        with mock.patch.object(rtis, "_pull_next_stream_wave", _stuck), \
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

    def test_wave1_rollback_full_rebuild_preserves_wave0_supersedes_without_leaking_to_wave1(self) -> None:
        """Wave 1 full rebuild must preserve Wave 0 external supersedes while withholding it from Wave 1 SHAs."""
        with tempfile.TemporaryDirectory(prefix="art-477-w1rb-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"sup.txt": "base\n", "w1_bad.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c0 = _commit(repo, {"sup.txt": "c0-old\n", "c0_keep.txt": "keep\n"}, "feat: w0 superseded (#701)")
            c1_ok = _commit(repo, {"w1_ok.txt": "ok\n"}, "feat: w1 part A (#702)")
            c1_bad = _commit(repo, {"w1_bad.txt": "rel-bad\n"}, "feat: w1 part B (#703)")
            c2_clean = _commit(repo, {"w2_clean.txt": "clean\n"}, "feat: w2 clean (#704)")
            c_sup = _commit(repo, {"sup.txt": "main-sup\n", "sup_landed.txt": "yes\n"}, "fix: supersede c0 (#705)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"sup.txt": "main-sup\n", "w1_bad.txt": "main-bad\n"}, "main hotfix")

            items = {
                c0: _verified_item(c0, 701, issues=[7001], merged_at="2026-12-18T00:00:00Z"),
                c1_ok: _verified_item(c1_ok, 702, issues=[7002]),
                c1_bad: _verified_item(c1_bad, 703, issues=[7002]),
                c2_clean: _verified_item(c2_clean, 704, issues=[7003]),
                c_sup: _verified_item(c_sup, 705, issues=[7004], supersedes=[c0], merged_at="2026-12-18T00:00:00Z"),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-25", "staging/477-w1rb",
                "refs/heads/release/2026-12-25",
                cut_sha=c0, partial_batch=True,
                raw_commit_shas=[base, c0, c1_ok, c1_bad, c2_clean, c_sup],
                already_replayed_shas={base},
                commit_shas=[c0], commit_shas_count=1,
                verified_integrated=[items[c0]],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=3, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed], [701, 705, 704])
            self.assertEqual({e["commit"] for e in replay_ej}, {c1_ok, c1_bad})
            files = set(_ok(repo, "ls-tree", "-r", "--name-only", base_sha).splitlines())
            self.assertIn("c0_keep.txt", files)
            self.assertIn("sup_landed.txt", files)
            self.assertIn("w2_clean.txt", files)
            self.assertNotIn("w1_ok.txt", files)

            # Direct scope check: _make_wave0_scoped_supersedes allows Wave 0 SHAs and blocks Wave 1 SHAs.
            provider = lambda sha: [{"sha": sha}]
            scoped = rtis._make_wave0_scoped_supersedes(provider, frozenset({c0.lower()}))
            assert scoped is not None
            self.assertEqual(scoped(c0), [{"sha": c0}])
            self.assertEqual(scoped(c1_bad), ())

    def test_extra_unverified_propagates_across_waves_and_pool_shas_reads_flat_keys(self) -> None:
        """Tail-discovered extra_unverified writes back to blocking_pool so later waves block same-issue siblings."""
        self.assertEqual(rtis._stream_item_sha({"commit": {"sha": "aaa"}}), "aaa")
        self.assertEqual(rtis._stream_item_sha({"commit_sha": "bbb"}), "bbb")
        self.assertEqual(rtis._stream_item_sha({"sha": "ccc"}), "ccc")
        self.assertEqual(rtis._stream_item_sha({"commit": "ddd"}), "ddd")

        with tempfile.TemporaryDirectory(prefix="art-477-extra-u-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c0 = _commit(repo, {"f0.txt": "0\n"}, "feat: w0 (#801)")
            c1 = _commit(repo, {"f1.txt": "1\n"}, "feat: i802 part 1 (#802)")
            c2 = _commit(repo, {"f2.txt": "2\n"}, "feat: i802 unverified (#803)")
            c3 = _commit(repo, {"f3.txt": "3\n"}, "feat: i802 part 3 (#804)")
            c4 = _commit(repo, {"f4.txt": "4\n"}, "feat: i803 clean (#805)")
            _ok(repo, "checkout", "main")

            items = {
                c0: _verified_item(c0, 801, issues=[8001]),
                c1: _verified_item(c1, 802, issues=[8002]),
                c3: _verified_item(c3, 804, issues=[8002]),
                c4: _verified_item(c4, 805, issues=[8003]),
            }
            unver_c2 = _verified_item(c2, 803, issues=[8002])
            unver_c2["reason"] = "missing_ci"
            meta_map = {it["pr_number"]: it["pr_meta"] for it in [*items.values(), unver_c2]}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            sha_to_pr[c2] = 803
            audit_calls: List[List[str]] = []

            def _audit(shas: Sequence[str], *, tail_shas: Sequence[str] = ()):
                audit_calls.append(list(shas))
                ver = [dict(items[s]) for s in shas if s in items]
                unv = [dict(unver_c2)] if c2 in shas else []
                return ver, unv

            ejected: List[Dict[str, Any]] = []
            batch_state: Dict[str, Any] = {}
            _base, replayed, _rej = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-25", "staging/477-extra-u",
                "refs/heads/release/2026-12-25",
                cut_sha=c0, partial_batch=True,
                raw_commit_shas=[base, c0, c1, c2, c3, c4],
                already_replayed_shas={base},
                commit_shas=[c0], commit_shas_count=1,
                verified_integrated=[items[c0]],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=ejected, batch_state=batch_state,
                run_audit_fn=_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed], [801, 805])
            self.assertNotIn(802, [it["pr_number"] for it in replayed])
            self.assertNotIn(804, [it["pr_number"] for it in replayed])

    def test_same_wave_full_rollback_preserves_convergence_ref_and_logs_wave0_rollback(self) -> None:
        """Full same-wave rollback must not clear convergence_ref_out; Wave 0 rollback_unpaired stays visible in logs."""
        import io
        from contextlib import redirect_stderr

        with tempfile.TemporaryDirectory(prefix="art-477-fullrb-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"bad.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c0 = _commit(repo, {"w0.txt": "0\n"}, "feat: w0 clean (#901)")
            c1_ok = _commit(repo, {"w1_a.txt": "a\n"}, "feat: w1 part A (#902)")
            c1_bad = _commit(repo, {"bad.txt": "rel\n"}, "feat: w1 part B (#903)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"bad.txt": "main\n"}, "main hotfix")

            items = {
                c0: _verified_item(c0, 901, issues=[9001]),
                c1_ok: _verified_item(c1_ok, 902, issues=[9002]),
                c1_bad: _verified_item(c1_bad, 903, issues=[9002]),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            conv_out: List[str] = []
            _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-25", "staging/477-fullrb",
                "refs/heads/release/2026-12-25",
                cut_sha=c0, partial_batch=True,
                raw_commit_shas=[base, c0, c1_ok, c1_bad],
                already_replayed_shas={base},
                commit_shas=[c0], commit_shas_count=1,
                verified_integrated=[items[c0]],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state={},
                run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
                convergence_ref_out=conv_out,
            )
            self.assertEqual([it["pr_number"] for it in replayed], [901])
            self.assertEqual({e["commit"] for e in replay_ej}, {c1_ok, c1_bad})
            self.assertEqual(conv_out, [c0])

        with tempfile.TemporaryDirectory(prefix="art-477-w0log-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"bad.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            w0_ok = _commit(repo, {"w0_a.txt": "a\n"}, "feat: w0 part A (#911)")
            w0_bad = _commit(repo, {"bad.txt": "rel\n"}, "feat: w0 part B (#912)")
            w1_clean = _commit(repo, {"w1_ok.txt": "ok\n"}, "feat: w1 clean (#913)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"bad.txt": "main\n"}, "main hotfix")

            items = {
                w0_ok: _verified_item(w0_ok, 911, issues=[9100]),
                w0_bad: _verified_item(w0_bad, 912, issues=[9100]),
                w1_clean: _verified_item(w1_clean, 913, issues=[9101]),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            buf = io.StringIO()
            with redirect_stderr(buf):
                _base2, replayed2, _ej2 = _initialize_and_top_up_staging_branch(
                    object(), str(repo), main_sha, "release/2026-12-25", "staging/477-w0log",
                    "refs/heads/release/2026-12-25",
                    cut_sha=w0_bad, partial_batch=True,
                    raw_commit_shas=[base, w0_ok, w0_bad, w1_clean],
                    already_replayed_shas={base},
                    commit_shas=[w0_ok, w0_bad], commit_shas_count=2,
                    verified_integrated=[items[w0_ok], items[w0_bad]],
                    unverified_integrated=[], isolated_unverified=[],
                    effective_max=1, isolate_unverified=True,
                    ejected=[], batch_state={},
                    run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                    initialize_staging_branch_fn=rti.initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                    repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
                )
            self.assertEqual([it["pr_number"] for it in replayed2], [913])
            self.assertIn("rollback_unpaired=1", buf.getvalue())

    def test_high_conflict_slow_progress_waves_reach_quota_without_false_circuit_break(self) -> None:
        """Multi-wave high-conflict stream advances slowly past conflicts until quota is met."""
        import io
        from contextlib import redirect_stderr

        with tempfile.TemporaryDirectory(prefix="art-477-slow-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"hot.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            b1 = _commit(repo, {"hot.txt": "rel-1\n"}, "feat: bad 1 (#951)")
            b2 = _commit(repo, {"hot.txt": "rel-2\n"}, "feat: bad 2 (#952)")
            g1 = _commit(repo, {"good1.txt": "1\n"}, "feat: good 1 (#953)")
            b3 = _commit(repo, {"hot.txt": "rel-3\n"}, "feat: bad 3 (#954)")
            b4 = _commit(repo, {"hot.txt": "rel-4\n"}, "feat: bad 4 (#955)")
            g2 = _commit(repo, {"good2.txt": "2\n"}, "feat: good 2 (#956)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"hot.txt": "main\n"}, "main hotfix")

            items = {
                b1: _verified_item(b1, 951, issues=[9501]),
                b2: _verified_item(b2, 952, issues=[9502]),
                g1: _verified_item(g1, 953, issues=[9503]),
                b3: _verified_item(b3, 954, issues=[9504]),
                b4: _verified_item(b4, 955, issues=[9505]),
                g2: _verified_item(g2, 956, issues=[9506]),
            }
            meta_map = {it["pr_number"]: it["pr_meta"] for it in items.values()}
            sha_to_pr = {sha: it["pr_number"] for sha, it in items.items()}
            batch_state: Dict[str, Any] = {"prefix_truncated": True, "partial_batch": True}
            buf = io.StringIO()
            with redirect_stderr(buf):
                _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                    object(), str(repo), main_sha, "release/2026-12-25", "staging/477-slow",
                    "refs/heads/release/2026-12-25",
                    cut_sha=b1, partial_batch=True,
                    raw_commit_shas=[base, b1, b2, g1, b3, b4, g2],
                    already_replayed_shas={base},
                    commit_shas=[b1], commit_shas_count=1,
                    verified_integrated=[items[b1]],
                    unverified_integrated=[], isolated_unverified=[],
                    effective_max=2, isolate_unverified=True,
                    ejected=[], batch_state=batch_state,
                    run_audit_fn=lambda shas: ([dict(items[s]) for s in shas if s in items], []),
                    initialize_staging_branch_fn=rti.initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                    repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
                )
            self.assertEqual([it["pr_number"] for it in replayed], [953, 956])
            self.assertEqual(count_net_effective_issues(replayed), 2)
            self.assertEqual({e["commit"] for e in replay_ej}, {b1, b2, b3, b4})
            self.assertEqual(batch_state.get("selected_commits"), 2)
            self.assertIn("selected_commits=2", buf.getvalue())

    def test_wave1_overflow_into_carry_over_never_leaks_wave0_supersedes_in_wave2(self) -> None:
        """Wave 1 overflow into st.carry_over consumed in Wave 2 must never hit Wave 0 tail_supersedes_provider."""
        from unittest import mock

        aaaa = "a" * 40
        bbbb = "b" * 40
        cccc = "c" * 40
        item_a = _verified_item(aaaa, 961, issues=[9601])
        item_b = _verified_item(bbbb, 962, issues=[9602])
        item_c = _verified_item(cccc, 963, issues=[9603])

        provider_calls: List[str] = []

        def wave0_provider(target_sha: str) -> List[Dict[str, Any]]:
            provider_calls.append(target_sha)
            return [{"commit": {"sha": "d" * 40}, "pr_number": 999}]

        def _audit(shas: Sequence[str], *, tail_shas: Sequence[str] = ()):
            # Wave 1 scans [bbbb] and prepare_staging_attested_batch returns [bbbb, cccc] so cccc overflows into carry_over.
            if list(shas) == [bbbb]:
                return [dict(item_b), dict(item_c)], []
            return [], []

        wave_idx = {"n": 0}

        def _fake_replay(items, run_git, **kw):
            ext_fn = kw.get("external_later_items_fn")
            wave_idx["n"] += 1
            shas = [it["commit"]["sha"] for it in items]
            # Probe both Wave 0 SHA (aaaa) and current wave's SHA through the provider passed to replay.
            self.assertIsNotNone(ext_fn)
            wave0_res = ext_fn(aaaa)
            self.assertEqual(len(wave0_res), 1)
            for s in shas:
                self.assertEqual(ext_fn(s), (), f"Wave 0 supersedes provider leaked to non-Wave-0 SHA {s}")
            if shas == [bbbb]:
                # Wave 1 fails to replay bbbb so quota remains open and Wave 2 drains cccc from st.carry_over.
                return [], [{"number": 962, "commit": bbbb, "reason": "conflict"}]
            return list(items), []

        replayed = [dict(item_a)]
        replay_ej: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}

        def _fake_git(args: Sequence[str]):
            return type("_Proc", (), {"returncode": 0, "stdout": "e" * 40 + "\n", "stderr": ""})()

        with mock.patch.object(rtis, "replay_verified_commits", side_effect=_fake_replay):
            _head, _ver, streamed = _stream_top_up_waves(
                "staging/w1-overflow", "0" * 40, aaaa, [aaaa, bbbb, cccc], set(), 1,
                [dict(item_a)], [], [], replayed, replay_ej, [], set(), {},
                effective_max=2, convergence_ref="refs/heads/release/2026-12-25",
                isolate_unverified=True, ejected=[], prior_blocking_pool=(),
                run_audit_fn=_audit,
                initialize_staging_branch_fn=lambda *a, **k: (aaaa, replayed, replay_ej),
                run_git=_fake_git,
                init_kwargs={"external_later_items_fn": wave0_provider},
                batch_state=batch_state, is_bridge=None, tmpdir=".", repo_name=REPO,
                get_pr_meta=None, resolve_pr_num=None,
            )
        self.assertTrue(streamed)
        self.assertEqual(wave_idx["n"], 2)
        self.assertEqual([it["commit"]["sha"] for it in replayed], [aaaa, cccc])
        # Underlying Wave 0 provider was ONLY ever invoked for aaaa (Wave 0), never for bbbb or cccc.
        self.assertEqual(set(provider_calls), {aaaa})

    def test_resolve_wave0_convergence_cut_guards_batch_rewritten_and_empty_commit_shas(self) -> None:
        """batch_rewritten reorder/truncation or empty commit_shas falls back to None; HOL isolation keeps cut."""
        it1 = {"commit": {"sha": "aaa"}}
        it2 = {"commit": {"sha": "bbb"}}
        it3 = {"commit": {"sha": "ccc"}}
        # Reorder without new SHA -> batch_rewritten must fall back to None.
        self.assertIsNone(_resolve_wave0_convergence_cut(
            [it2, it1], ["aaa", "bbb"], ["aaa", "bbb"],
            {"skip_reason": "batch_rewritten"}, cap_deferred=(), cut_sha="bbb",
        ))
        # Empty commit_shas -> must fall back to None.
        self.assertIsNone(_resolve_wave0_convergence_cut(
            [it1], ["aaa"], [],
            {"skip_reason": "batch_rewritten"}, cap_deferred=(), cut_sha="aaa",
        ))
        # HOL unverified isolation subset (pre_prepare_shas == prepared_shas) -> preserves cut_sha.
        self.assertEqual(_resolve_wave0_convergence_cut(
            [it3], ["ccc"], ["aaa", "bbb", "ccc"],
            {"skip_reason": "batch_rewritten"}, cap_deferred=(), cut_sha="ccc",
        ), "ccc")

    def test_wave0_tail_ejected_sha_not_reaudited_or_duplicated_in_real_git(self) -> None:
        """P0: Wave 0 tail-pull ejection into ctx.ejected must be skipped by later stream waves."""
        with tempfile.TemporaryDirectory(prefix="art-477-p0-dedup-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            c1 = _commit(repo, {"a.txt": "1\n"}, "feat: issue 900 (#4740)\n\nCloses #900")
            c2 = _commit(repo, {"b1.txt": "2\n"}, "feat: issue 901 part1 (#4741)\n\nCloses #901")
            c3_unv = _commit(repo, {"b2.txt": "3\n"}, "feat: issue 901 unverified (#4742)\n\nCloses #901")
            c4_tail = _commit(repo, {"b3.txt": "4\n"}, "feat: issue 901 tail (#4743)\n\nCloses #901")
            c5_good = _commit(repo, {"c.txt": "5\n"}, "feat: issue 902 (#4745)\n\nCloses #902")
            _ok(repo, "checkout", "main")

            item_c1 = _verified_item(c1, 4740, issues=[900])
            item_c2 = _verified_item(c2, 4741, issues=[901])
            item_c4 = _verified_item(c4_tail, 4743, issues=[901])
            item_c5 = _verified_item(c5_good, 4745, issues=[902])
            unv_c3 = {
                "commit": {"sha": c3_unv},
                "pr_number": 4742,
                "pr_meta": {
                    "number": 4742, "state": "MERGED",
                    "body": "Closes #901",
                    "closingIssuesReferences": [{"number": 901, "repository": {"nameWithOwner": REPO}}],
                },
                "reason": "missing_review_evidence",
            }
            by_sha = {c1: item_c1, c2: item_c2, c4_tail: item_c4, c5_good: item_c5}
            audit_counts: Dict[str, int] = {}

            def _run_audit(shas: Sequence[str]):
                ver: List[Dict[str, Any]] = []
                for s in shas:
                    audit_counts[s] = audit_counts.get(s, 0) + 1
                    if s in by_sha:
                        ver.append(dict(by_sha[s]))
                return ver, []

            ejected: List[Dict[str, Any]] = [
                {"number": 4742, "commit": c3_unv, "reason": "evidence: missing_review_evidence"},
            ]
            pr_metas = {
                4740: item_c1["pr_meta"],
                4741: item_c2["pr_meta"],
                4742: unv_c3["pr_meta"],
                4743: item_c4["pr_meta"],
                4745: item_c5["pr_meta"],
            }
            batch_state: Dict[str, Any] = {}
            _base_sha, replayed, _replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-25", "staging/p0-dedup",
                "refs/heads/release/2026-12-25",
                cut_sha=c3_unv, partial_batch=True,
                raw_commit_shas=[c1, c2, c3_unv, c4_tail, c5_good],
                already_replayed_shas=set(),
                commit_shas=[c1, c2, c3_unv],
                commit_shas_count=3,
                verified_integrated=[dict(item_c1), dict(item_c2)],
                unverified_integrated=[unv_c3],
                isolated_unverified=[unv_c3],
                effective_max=2,
                isolate_unverified=True,
                ejected=ejected,
                batch_state=batch_state,
                run_audit_fn=_run_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name=REPO,
                get_pr_meta=lambda pr_num: pr_metas.get(pr_num),
                resolve_pr_num=lambda sha: {c1: 4740, c2: 4741, c3_unv: 4742, c4_tail: 4743, c5_good: 4745}.get(sha),
            )
            # c4_tail was tail-pulled and deferred in Wave 0 -> MUST NOT be re-audited in Wave 1.
            self.assertEqual(audit_counts.get(c4_tail), 1)
            self.assertEqual([it["commit"]["sha"] for it in replayed], [c1, c5_good])
            pairs = [(e.get("number"), str(e.get("commit") or "").strip().lower()) for e in ejected]
            self.assertEqual(len(pairs), len(set(pairs)), f"Duplicate (number, commit) in ejected: {pairs}")
            reasons_by_sha = {
                str(e["commit"]).strip(): str(e["reason"]).strip()
                for e in ejected
                if str(e.get("commit") or "").strip() and str(e.get("reason") or "").strip()
            }
            self.assertEqual(len(ejected), len(reasons_by_sha))
            self.assertIn(c4_tail, reasons_by_sha)
            self.assertIn(c2, reasons_by_sha)
            self.assertIn(c3_unv, reasons_by_sha)

    def test_extend_unique_ejections_and_blocking_pool_deduplicate_idempotently(self) -> None:
        """Shared helpers enforce idempotent SHA/(number, commit) dedup across calls and lists."""
        dst: List[Dict[str, Any]] = [{"number": 4741, "commit": "A" * 40, "reason": "r1"}]
        extra: List[Dict[str, Any]] = [{"number": 4781, "commit": "b" * 40, "reason": "r2"}]
        extend_unique_ejections(
            dst,
            [
                {"number": 4741, "commit": "a" * 40, "reason": "dup-case"},
                {"number": 4781, "commit": "B" * 40, "reason": "dup-extra"},
                {"number": 4836, "commit": "c" * 40, "reason": "r3"},
                {"number": 4836, "commit": "c" * 40, "reason": "dup-in-batch"},
                {"number": 9001, "reason": "commitless"},
                {"number": 9001, "reason": "commitless-dup"},
            ],
            extra_seen=extra,
        )
        self.assertEqual(len(dst), 3)
        self.assertEqual([e["number"] for e in dst], [4741, 4836, 9001])

        # Mixed-key dedup: commitless -> SHA upgrades in place; SHA -> commitless skips;
        # distinct SHAs for the same PR (multi-commit PR) remain preserved.
        mixed: List[Dict[str, Any]] = [{"number": 9101, "reason": "commitless"}]
        extend_unique_ejections(
            mixed,
            [
                {"number": 9101, "commit": "e" * 40, "reason": "with-sha"},
                {"number": 9101, "commit": "E" * 40, "reason": "dup-sha-case"},
                {"number": 9101, "reason": "dup-commitless-after-sha"},
                {"number": 9101, "commit": "f" * 40, "reason": "second-commit-same-pr"},
                {"number": 9102, "commit": "1" * 40, "reason": "sha-first"},
                {"number": 9102, "reason": "commitless-after-sha"},
                {"number": 9103, "reason": "commitless-in-batch"},
                {"number": 9103, "commit": "2" * 40, "reason": "sha-upgrades-in-batch"},
                {"number": 4781, "reason": "commitless-blocked-by-extra-seen-sha"},
            ],
            extra_seen=extra,
        )
        self.assertEqual(
            [(e["number"], e.get("commit")) for e in mixed],
            [(9101, "e" * 40), (9101, "f" * 40), (9102, "1" * 40), (9103, "2" * 40)],
        )

        # Mixed-key dedup with "pr_number" (e.g. combine_with_commit_missing_target) and bool rejection.
        pr_key_mixed: List[Dict[str, Any]] = [
            {"pr_number": 3997, "reason": "commitless-pr-number"},
            {"number": 3998, "commit": "4" * 40, "reason": "sha-with-number"},
            {"pr_number": 1, "reason": "real-pr-1"},
        ]
        extend_unique_ejections(
            pr_key_mixed,
            [
                {"pr_number": 3997, "commit": "3" * 40, "reason": "pr-number-sha-upgrade"},
                {"number": 3997, "commit": "3" * 40, "reason": "dup-same-sha-number-key"},
                {"number": 3997, "reason": "commitless-number-after-pr-number-sha"},
                {"pr_number": 3997, "reason": "commitless-pr-number-after-sha"},
                {"pr_number": 3998, "reason": "commitless-pr-number-after-number-sha"},
                {"pr_number": 3999, "reason": "commitless-pr-number-in-batch"},
                {"number": 3999, "commit": "5" * 40, "reason": "number-sha-upgrades-pr-number"},
                {"pr_number": True, "reason": "bool-pr-number-not-pr-1"},
                {"number": True, "reason": "bool-number-not-pr-1"},
            ],
        )
        self.assertEqual(
            [(e.get("number") if e.get("number") is not None else e.get("pr_number"), e.get("commit")) for e in pr_key_mixed],
            [
                (3997, "3" * 40),
                (3998, "4" * 40),
                (1, None),
                (3999, "5" * 40),
                (True, None),
                (True, None),
            ],
        )

        pool: List[Any] = [{"commit": {"sha": "a" * 40}, "reason": "x"}]
        extend_unique_blocking_pool(
            pool,
            [
                {"commit": {"sha": "A" * 40}, "reason": "dup"},
                {"commit_sha": "d" * 40, "reason": "new"},
                {"sha": "D" * 40, "reason": "dup2"},
            ],
        )
        self.assertEqual(len(pool), 2)

    def test_resolve_max_stream_waves_env_bounds_and_safe_cap_exit(self) -> None:
        """P1: AIMBA_MAX_STREAM_WAVES validates bounds and safely caps _stream_top_up_waves."""
        import io
        import os
        from unittest import mock

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(MAX_STREAM_WAVES_ENV_VAR, None)
            self.assertEqual(resolve_max_stream_waves(), DEFAULT_MAX_STREAM_WAVES)
        self.assertEqual(resolve_max_stream_waves(env_value=""), DEFAULT_MAX_STREAM_WAVES)
        self.assertEqual(resolve_max_stream_waves(env_value="  "), DEFAULT_MAX_STREAM_WAVES)
        self.assertEqual(resolve_max_stream_waves(env_value="1"), 1)
        self.assertEqual(resolve_max_stream_waves(env_value=str(MAX_MAX_STREAM_WAVES)), MAX_MAX_STREAM_WAVES)
        for bad in ("0", "-1", str(MAX_MAX_STREAM_WAVES + 1), "abc", "1.5"):
            with self.assertRaises(ValueError):
                resolve_max_stream_waves(env_value=bad)
        with self.assertRaises(ValueError):
            resolve_max_stream_waves(True)  # type: ignore[arg-type]

        shas = [f"{i:040x}" for i in range(1, 6)]
        audit_calls: List[List[str]] = []

        def _always_unverified(chunk: Sequence[str]):
            audit_calls.append(list(chunk))
            return [], [{"commit_sha": s, "pr_number": 5000 + idx, "reason": "missing_ev"} for idx, s in enumerate(chunk)]

        ejected: List[Dict[str, Any]] = []
        replay_ej: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        stderr_buf = io.StringIO()
        with mock.patch.dict(os.environ, {MAX_STREAM_WAVES_ENV_VAR: "2"}), mock.patch("sys.stderr", stderr_buf):
            _head, _ver, streamed = _stream_top_up_waves(
                "staging/cap-waves", "0" * 40, "0" * 40, shas, set(), 0,
                [], [], [], [], replay_ej, [], set(), {},
                effective_max=1, convergence_ref="HEAD",
                isolate_unverified=True, ejected=ejected, prior_blocking_pool=(),
                run_audit_fn=_always_unverified,
                initialize_staging_branch_fn=lambda *a, **k: ("0" * 40, [], []),
                run_git=lambda _a: None, init_kwargs={}, batch_state=batch_state,
                is_bridge=None, tmpdir="/tmp", repo_name=REPO, get_pr_meta=None, resolve_pr_num=None,
            )
        self.assertFalse(streamed)
        self.assertEqual(len(audit_calls), 2)
        self.assertIn("event=stream_wave_cap_reached", stderr_buf.getvalue())
        self.assertIn("waves=2 max_waves=2", stderr_buf.getvalue())
        self.assertTrue(batch_state.get("prefix_truncated"))
        self.assertTrue(batch_state.get("partial_batch"))


if __name__ == "__main__":
    unittest.main()
