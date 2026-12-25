"""Regression tests for Issue #477 (Stage A/B quota/top-up + Pass 2 combine isolation + tail convergence_ref)."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from _release_train_conflict_reconciliation import partition_convergence_conflicts
from _release_train_integration_sync import _resolve_partial_batch_convergence_ref
import release_train_git_utils as rtgu
import release_train_selection_replay as rtsr


def _ok_proc(stdout: str = "") -> SimpleNamespace:
    return SimpleNamespace(returncode=0, stdout=stdout, stderr="")


class TestIssue477Regressions(unittest.TestCase):
    def test_bug1_stage_a_excludes_poisoned_atomic_unit_from_quota(self) -> None:
        s1, s2, s3, s4 = "a" * 40, "b" * 40, "c" * 40, "d" * 40
        raw = [s1, s2, s3, s4]
        repo_obj = {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}
        pr_meta = {
            10: {"number": 10, "title": "fix (#4033)", "body": "Refs #4033", "closingIssuesReferences": [{"number": 4033, "repository": repo_obj}]},
            11: {"number": 11, "title": "bad (#4033)", "body": "Refs #4033", "closingIssuesReferences": [{"number": 4033, "repository": repo_obj}]},
            12: {"number": 12, "title": "clean1 (#5001)", "body": "Refs #5001", "closingIssuesReferences": [{"number": 5001, "repository": repo_obj}]},
            13: {"number": 13, "title": "clean2 (#5002)", "body": "Refs #5002", "closingIssuesReferences": [{"number": 5002, "repository": repo_obj}]},
        }
        pr_by_sha = {s1: 10, s2: 11, s3: 12, s4: 13}

        def _audit(shas, *, tail_shas=()):
            ver, unver = [], []
            for s in shas:
                p = pr_by_sha[s]
                if p == 11:
                    unver.append({"commit": {"sha": s}, "pr_number": p, "pr_meta": pr_meta[p], "reason": "unverified"})
                else:
                    ver.append({"commit": {"sha": s}, "pr_number": p, "pr_meta": pr_meta[p]})
            return ver, unver

        with mock.patch.object(rtsr, "_verify_partial_batch_boundary"), mock.patch.object(rtsr, "_git_is_ancestor", return_value=True):
            commit_shas, partial, _, verified, _ = rtsr._audit_with_isolation_slot_budget(
                gh=None, tmpdir="/tmp", main_sha="0" * 40, raw_commit_shas=raw, already_replayed_shas=set(),
                effective_max=2, bridge_expanded=False, isolate_unverified=True,
                get_subject=lambda s: f"(#{pr_by_sha[s]})", get_pr_meta=lambda n: pr_meta[n],
                resolve_pr_num=lambda s: pr_by_sha[s], is_bridge=lambda s: False,
                batch_state={}, run_audit_fn=_audit, integration_ref="origin/release/2026-12-25",
                repo_name="oahcom/AiMemoryBrainArchitecture",
            )
        # s1 (#10) shares Issue #4033 with unverified s2 (#11) so it must not fill quota=2; scan must reach clean s3 (#12) & s4 (#13).
        self.assertIn(s3, commit_shas)
        self.assertIn(s4, commit_shas)
        self.assertFalse(partial)
        self.assertIn(12, [v["pr_number"] for v in verified])
        self.assertIn(13, [v["pr_number"] for v in verified])

    def test_bug2_stage_b_defers_cross_chunk_attested_and_continues_to_clean_tail(self) -> None:
        s_prev, s_att, s_clean, s_attestor = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        repo_obj = {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}
        metas = {
            100: {"number": 100, "title": "prev (#1000)", "body": "Refs #1000", "closingIssuesReferences": [{"number": 1000, "repository": repo_obj}]},
            4532: {"number": 4532, "title": "old (#4462)", "body": "Closes #4462", "closingIssuesReferences": [{"number": 4462, "repository": repo_obj}]},
            4758: {"number": 4758, "title": "clean (#4757)", "body": "Closes #4757", "closingIssuesReferences": [{"number": 4757, "repository": repo_obj}]},
            4664: {"number": 4664, "title": "attest (#4462)", "body": "Refs #4462", "closingIssuesReferences": [{"number": 4462, "repository": repo_obj}]},
        }
        replayed = [{"commit": {"sha": s_prev}, "pr_number": 100, "pr_meta": metas[100]}]
        replay_ej = []
        batch_state = {}

        def _audit(chunk, *, tail_shas=()):
            ver = []
            for s in chunk:
                if s == s_att:
                    ver.append({"commit": {"sha": s}, "pr_number": 4532, "attested_by_pr": 4664, "pr_meta": metas[4532]})
                elif s == s_clean:
                    ver.append({"commit": {"sha": s}, "pr_number": 4758, "pr_meta": metas[4758]})
                elif s == s_attestor:
                    ver.append({"commit": {"sha": s}, "pr_number": 4664, "pr_meta": metas[4664]})
            return ver, []

        def _fake_replay(items, run_git, **kwargs):
            return list(items), []

        with mock.patch("release_train_integration.replay_verified_commits", side_effect=_fake_replay):
            rtsr._top_up_replayed_slots(
                gh=None, tmpdir="/tmp", raw_commit_shas=[s_prev, s_att, s_clean, s_attestor],
                already_replayed_shas=set(), initial_cursor=1, replayed=replayed, replay_ejections=replay_ej,
                effective_max=2, convergence_ref="origin/release/2026-12-25",
                run_audit_fn=_audit, run_git=lambda args: _ok_proc("9" * 40),
                batch_state=batch_state, isolate_unverified=True, ejected=[],
                repo_name="oahcom/AiMemoryBrainArchitecture",
                resolve_pr_num=lambda s: {s_prev: 100, s_att: 4532, s_clean: 4758, s_attestor: 4664}.get(s),
                get_pr_meta=lambda n: metas[n],
            )
        replayed_prs = [it["pr_number"] for it in replayed]
        self.assertIn(4758, replayed_prs)
        self.assertNotIn(4532, replayed_prs)
        self.assertNotIn(4664, replayed_prs)
        self.assertTrue(batch_state.get("partial_batch"))

    def test_bug3_partition_convergence_conflicts_groups_combined_and_avoids_empty_cancel_collision(self) -> None:
        head_sha = "a" * 40
        comb_sha = "b" * 40
        normal_prev = {"commit": {"sha": "1" * 40}, "pr_number": 10, "replayed_sha": head_sha}
        empty_a = {"commit": {"sha": "2" * 40}, "pr_number": 20, "replayed_sha": head_sha, "combined_bundle_replay": True, "combined_empty_cancel": True}
        empty_b = {"commit": {"sha": "3" * 40}, "pr_number": 21, "replayed_sha": head_sha, "combined_bundle_replay": True, "combined_empty_cancel": True}
        comb_hit = {"commit": {"sha": "4" * 40}, "pr_number": 3997, "replayed_sha": comb_sha, "combined_bundle_replay": True}
        comb_sib = {"commit": {"sha": "5" * 40}, "pr_number": 4783, "replayed_sha": comb_sha, "combined_bundle_replay": True}

        files_by_sha = {
            "1" * 40: {"clean.py"},
            "2" * 40: {"conflict.py"},
            "3" * 40: {"other.py"},
            "4" * 40: {"conflict.py"},
            "5" * 40: {"workflow.yml"},
        }
        with mock.patch("_release_train_conflict_reconciliation._changed_files_for_commit", side_effect=lambda sha, rg: files_by_sha[sha]):
            conf, keep = partition_convergence_conflicts([normal_prev, empty_a, empty_b, comb_hit, comb_sib], {"conflict.py"}, lambda args: _ok_proc())
        conf_prs = {it["pr_number"] for it in conf}
        keep_prs = {it["pr_number"] for it in keep}
        self.assertEqual(conf_prs, {20, 21, 3997, 4783})
        self.assertEqual(keep_prs, {10})

    def test_bug3_pass2_uses_replay_step_with_combine_for_surviving_items(self) -> None:
        base_head = "0" * 40
        s_bad, s_c1, s_c2 = "1" * 40, "2" * 40, "3" * 40
        it_bad = {"commit": {"sha": s_bad}, "pr_number": 3997}
        it_c1 = {"commit": {"sha": s_c1}, "pr_number": 4431}
        it_c2 = {"commit": {"sha": s_c2}, "pr_number": 4836}
        calls = []

        def _fake_step(item, items_to_replay, idx, run_git, replayed, ejected, **kwargs):
            calls.append((item["pr_number"], [x["pr_number"] for x in items_to_replay], kwargs.get("replayed_ancestors") is not None))
            if item["pr_number"] == 4431:
                kwargs["folded_bundle_shas"].add(s_c2)
                replayed.extend([it_c1, it_c2])

        mt_results = iter([(True, ["edge.py"]), (False, [])])
        with mock.patch.object(rtgu, "merge_tree_conflicts", side_effect=lambda *a, **k: next(mt_results)), \
             mock.patch.object(rtgu, "partition_convergence_conflicts", return_value=([it_bad], [it_c1, it_c2])), \
             mock.patch.object(rtgu, "_replay_step_with_combine", side_effect=_fake_step):
            surv = rtgu._isolate_convergence_conflicts(
                "origin/release/2026-12-25", base_head, False, set(),
                [it_bad, it_c1, it_c2], [], lambda args: _ok_proc(),
                verified=[it_bad, it_c1, it_c2], landed_shas={s_bad, s_c1, s_c2},
            )
        self.assertEqual([x["pr_number"] for x in surv], [4431, 4836])
        self.assertEqual(calls, [(4431, [4431, 4836], True)])

    def test_bug4_tail_pulled_commit_forces_full_integration_ref(self) -> None:
        cut = "a" * 40
        tail = "b" * 40
        in_pfx = [{"commit": {"sha": cut}}]
        with_tail = [{"commit": {"sha": cut}}, {"commit": {"sha": tail}}]
        ref1, aligned1 = _resolve_partial_batch_convergence_ref(
            lambda args: _ok_proc(), "origin/release/2026-12-25",
            partial_batch=True, cut_sha=cut, verified_items=in_pfx, prefix_shas=[cut],
        )
        self.assertEqual((ref1, aligned1), (cut, cut))
        ref2, aligned2 = _resolve_partial_batch_convergence_ref(
            lambda args: _ok_proc(), "origin/release/2026-12-25",
            partial_batch=True, cut_sha=cut, verified_items=with_tail, prefix_shas=[cut],
        )
        self.assertEqual((ref2, aligned2), ("origin/release/2026-12-25", None))


if __name__ == "__main__":
    unittest.main()
