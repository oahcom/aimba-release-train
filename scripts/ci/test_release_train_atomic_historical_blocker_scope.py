"""Regression tests for historical blocked-attestor poison scoping in build_unified_atomic_units."""
from __future__ import annotations

import hashlib
import unittest
from typing import Any, Dict, Sequence

from scripts.ci._release_train_issue_bundle import build_unified_atomic_units

REPO = "oahcom/AiMemoryBrainArchitecture"

def _pr_item(
    pr_num: int,
    sha: str,
    issues: Sequence[int] = (),
    *,
    body: str = "",
    labels: Sequence[str] = (),
    combine_with_commits: Sequence[str] = (),
) -> Dict[str, Any]:
    refs = [{"number": i, "repository": {"nameWithOwner": REPO}} for i in issues]
    meta: Dict[str, Any] = {
        "number": pr_num,
        "title": f"PR #{pr_num}",
        "body": body,
        "labels": [{"name": lb} for lb in labels],
        "closingIssuesReferences": refs,
        "headRefOid": sha,
        "mergeCommit": {"oid": sha},
    }
    item: Dict[str, Any] = {"pr_number": pr_num, "commit": {"sha": sha, "message": body}, "pr_meta": meta}
    evidence: Dict[str, Any] = {
        "verified_head_sha": sha,
        "verified_pr_body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    if combine_with_commits:
        evidence["combine_with_commits"] = list(combine_with_commits)
    item["review_evidence"] = evidence
    return item

def _blocked(pr_num: int, sha: str, issues: Sequence[int], *, labels: Sequence[str], reason: str) -> Dict[str, Any]:
    item = _pr_item(pr_num, sha, issues, labels=labels)
    item["reason"] = reason
    item["blocked_attestor"] = True
    return item

class TestAtomicHistoricalBlockerScope(unittest.TestCase):
    def test_active_combine_edge_to_historical_soft_blocked_commit_does_not_defer(self) -> None:
        sha_a, sha_b = "a" * 40, "b" * 40
        body = f"Refs #3334\nAimba-Combine-With-Commit: {sha_a}"
        active = _pr_item(4884, sha_b, [3334], body=body, combine_with_commits=[sha_a])
        blocked = _blocked(4563, sha_a, [3334], labels=("release-ejected",), reason="blocked_attestor:release-ejected")

        surviving, deferred = build_unified_atomic_units(
            [active], [blocked], REPO, historical_blocked_shas=[sha_a],
        )
        self.assertEqual(deferred, [])
        self.assertEqual([it["pr_number"] for it in surviving], [4884])
        self.assertEqual(surviving[0]["atomic_unit_id"], "unit:issue:3334")

    def test_shared_issue_key_with_historical_blocked_attestor_does_not_poison_active(self) -> None:
        sha_a, sha_b = "c" * 40, "d" * 40
        active = _pr_item(5001, sha_b, [1872])
        blocked = _blocked(
            4212, sha_a, [1872], labels=("needs-owner-triage",), reason="blocked_attestor:needs-owner-triage",
        )

        surviving, deferred = build_unified_atomic_units(
            [active], [blocked], REPO, historical_blocked_shas=[sha_a],
        )
        self.assertEqual(deferred, [])
        self.assertEqual([it["pr_number"] for it in surviving], [5001])

    def test_combine_edge_to_hard_non_convergeable_historical_blocker_still_defers(self) -> None:
        sha_a, sha_b = "e" * 40, "f" * 40
        body = f"Aimba-Combine-With-Commit: {sha_a}"
        active = _pr_item(4858, sha_b, (), body=body, combine_with_commits=[sha_a])
        blocked = _blocked(4431, sha_a, [], labels=("owner-reject",), reason="blocked_attestor:owner-reject")

        surviving, deferred = build_unified_atomic_units(
            [active], [blocked], REPO, historical_blocked_shas=[sha_a],
        )
        self.assertEqual(surviving, [])
        self.assertEqual([it["pr_number"] for it in deferred], [4858])
        self.assertTrue(deferred[0]["reason"].startswith("atomic_unit_blocked_by_unverified_sibling:"))

    def test_historical_blocked_attestor_without_concrete_reason_still_poisons(self) -> None:
        sha_a, sha_b = "1" * 40, "2" * 40
        active = _pr_item(103, sha_b, [600])
        blocked = _pr_item(104, sha_a, [600])
        blocked["blocked_attestor"] = True

        surviving, deferred = build_unified_atomic_units(
            [active], [blocked], REPO, historical_blocked_shas=[sha_a],
        )
        self.assertEqual(surviving, [])
        self.assertEqual([it["pr_number"] for it in deferred], [103])

if __name__ == "__main__":
    unittest.main()
