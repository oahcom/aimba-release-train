"""Regression test for Stage A phantom quota compensation via streaming top-up (Issue #477)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.ci.release_train_integration as rti
import scripts.ci.release_train_selection_replay as rtsr
from scripts.ci._release_train_batch_floor import count_net_effective_issues
from scripts.ci.test_release_train_issue_477_regressions import (
    REPO,
    _commit,
    _init_repo,
    _ok,
    _verified_item,
)


class TestIssue477StageAQuotaCompensation(unittest.TestCase):
    """Stage A phantom quota from a poisoned atomic unit is compensated by streaming top-up."""

    def test_stage_a_phantom_quota_is_compensated_by_streaming_top_up(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-477-stage-a-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-25", base)
            s1 = _commit(repo, {"a.txt": "1\n"}, "feat: a (#10)")
            s2 = _commit(repo, {"b.txt": "2\n"}, "feat: b (#11)")
            s3 = _commit(repo, {"c.txt": "3\n"}, "feat: c (#12)")
            s4 = _commit(repo, {"d.txt": "4\n"}, "feat: d (#13)")
            _ok(repo, "checkout", "main")

            items = {
                s1: _verified_item(s1, 10, issues=[4033]),
                s3: _verified_item(s3, 12, issues=[5001]),
                s4: _verified_item(s4, 13, issues=[5002]),
            }
            bad = _verified_item(s2, 11, issues=[4033])
            bad["reason"] = "unverified"
            all_meta = {it["pr_number"]: it["pr_meta"] for it in [*items.values(), bad]}
            sha_to_pr = {s1: 10, s2: 11, s3: 12, s4: 13}

            def audit(shas, *, tail_shas=()):
                verified = [dict(items[s]) for s in shas if s in items]
                unverified = [dict(bad)] if s2 in shas else []
                return verified, unverified

            raw = [base, s1, s2, s3, s4]
            stage_a_state = {}
            with mock.patch.object(rtsr, "_verify_partial_batch_boundary"):
                cs, partial, cut, ver, unver = rtsr._audit_with_isolation_slot_budget(
                    None, str(repo), base, raw, {base},
                    effective_max=2, bridge_expanded=False, isolate_unverified=True,
                    get_subject=lambda s: f"(#{sha_to_pr.get(s, 0)})",
                    get_pr_meta=lambda n: all_meta[n],
                    resolve_pr_num=lambda s: sha_to_pr.get(s),
                    is_bridge=lambda s: False,
                    batch_state=stage_a_state,
                    run_audit_fn=audit,
                    integration_ref="refs/heads/release/2026-12-25",
                )
            # Stage A counts poisoned s1 toward quota (stops before s4); streaming top-up must compensate.
            self.assertTrue(partial)
            self.assertNotIn(s4, cs)

            stage_b_state = {}
            _b, replayed, rej = rtsr._initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-25", "staging/e2e",
                "refs/heads/release/2026-12-25",
                cut_sha=cut, partial_batch=partial, raw_commit_shas=raw, already_replayed_shas={base},
                commit_shas=cs, commit_shas_count=len(cs),
                verified_integrated=list(ver), unverified_integrated=list(unver),
                isolated_unverified=[], effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=stage_b_state,
                run_audit_fn=audit, initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *a, **k: None, repo_name=REPO,
                get_pr_meta=lambda n: all_meta[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            prs = [it["pr_number"] for it in replayed]
            self.assertEqual(count_net_effective_issues(replayed), 2)
            self.assertEqual(prs, [12, 13])
            self.assertEqual(rej, [])


if __name__ == "__main__":
    unittest.main()
