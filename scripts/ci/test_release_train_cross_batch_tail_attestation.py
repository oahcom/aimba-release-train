"""Regression tests for Stage 0B-3: cross-batch tail attestation promotion & blocked_attestor filtering."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from scripts.ci._release_train_attested_replay import prepare_staging_attested_batch


def _git(repo: Path, *args: str) -> str:
    p = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
        cwd=str(repo), capture_output=True, text=True, check=True,
    )
    return p.stdout.strip()


def _make_record(
    sha: str,
    pr_number: int,
    *,
    body: str,
    labels: Sequence[str] = ("ready-for-release",),
    closing_issues: Sequence[int] = (),
    comments: Sequence[Dict[str, Any]] = (),
    reason: str = "",
    blocked_attestor: bool = False,
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "commit": {"sha": sha, "subject": f"PR #{pr_number}", "message": f"PR #{pr_number}\n\n{body}"},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "mergedAt": "2026-12-26T00:00:00Z",
            "mergeCommit": {"oid": sha},
            "body": body,
            "labels": [{"name": lb} for lb in labels],
            "closingIssuesReferences": [{"number": n, "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}} for n in closing_issues],
            "comments": list(comments),
        },
    }
    if reason:
        rec["reason"] = reason
    if blocked_attestor:
        rec["blocked_attestor"] = True
    return rec


class TestCrossBatchTailAttestationPromotion(unittest.TestCase):
    def _build_repo(self) -> Tuple[Path, str, str, str]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init", "-b", "release")
        (repo / "base.txt").write_text("base\n", encoding="utf-8")
        _git(repo, "add", "base.txt")
        _git(repo, "commit", "-m", "base")

        (repo / "a.txt").write_text("a\n", encoding="utf-8")
        _git(repo, "add", "a.txt")
        _git(repo, "commit", "-m", "fix(ci): target A (#4429)\n\nCloses #4409")
        sha_a = _git(repo, "rev-parse", "HEAD")

        att_block = json.dumps({"version": 1, "attested_commits": [sha_a], "reason": "1-to-1 attest"})
        (repo / "b.txt").write_text("b\n", encoding="utf-8")
        _git(repo, "add", "b.txt")
        _git(repo, "commit", "-m", f"docs: attest A (#4857)\n\n<!-- aimba-retroactive-attestation: {att_block} -->")
        sha_b = _git(repo, "rev-parse", "HEAD")

        (repo / "c.txt").write_text("c\n", encoding="utf-8")
        _git(repo, "add", "c.txt")
        _git(repo, "commit", "-m", f"fix(ci): combine A (#4858)\n\nRefs #4409\nAimba-Combine-With-Commit: {sha_a}")
        sha_c = _git(repo, "rev-parse", "HEAD")
        return repo, sha_a, sha_b, sha_c

    def test_tail_sibling_promoted_by_already_verified_attestor_in_extra_verified(self) -> None:
        repo, sha_a, sha_b, sha_c = self._build_repo()
        att_block = json.dumps({"version": 1, "attested_commits": [sha_a], "reason": "1-to-1 attest"})
        rec_a_blocked = _make_record(
            sha_a, 4429, body="Closes #4409", labels=("release-ejected",),
            closing_issues=(4409,), reason="blocked_attestor:release-ejected", blocked_attestor=True,
        )
        rec_b_ver = _make_record(
            sha_b, 4857, body=f"<!-- aimba-retroactive-attestation: {att_block} -->",
            labels=("ready-for-release", "no-issue-required"),
        )
        rec_c_ver = _make_record(
            sha_c, 4858, body=f"Refs #4409\nAimba-Combine-With-Commit: {sha_a}",
            labels=("ready-for-release",),
        )
        meta_map = {4429: rec_a_blocked["pr_meta"], 4857: rec_b_ver["pr_meta"], 4858: rec_c_ver["pr_meta"]}
        sha_to_pr = {sha_a: 4429, sha_b: 4857, sha_c: 4858}

        def run_audit_fn(shas: Sequence[str], *, tail_commit_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            v, u = [], []
            for s in shas:
                if s == sha_b:
                    v.append(dict(rec_b_ver))
                elif s == sha_a:
                    # Simulate tail_commit_shas missing sha_b -> returns rec_a_blocked in unverified
                    u.append(dict(rec_a_blocked))
            return v, u

        ejected: List[Dict[str, Any]] = []
        bundled = prepare_staging_attested_batch(
            verified_integrated=[rec_b_ver, rec_c_ver],
            raw_commit_shas=[sha_a, sha_b, sha_c],
            already_replayed_shas=set(),
            run_audit_fn=run_audit_fn,
            ejected=ejected,
            batch_state={},
            blocked_attestor_ledger=[rec_a_blocked],
            repo_dir=str(repo),
            repo_name="oahcom/AiMemoryBrainArchitecture",
            get_pr_meta=lambda n: meta_map.get(n),
            resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        bundled_prs = {it["pr_number"] for it in bundled}
        self.assertEqual(bundled_prs, {4429, 4857, 4858})
        self.assertEqual(ejected, [])

    def test_hard_non_convergeable_owner_reject_sibling_still_blocks_unit_fail_closed(self) -> None:
        repo, sha_a, sha_b, sha_c = self._build_repo()
        att_block = json.dumps({"version": 1, "attested_commits": [sha_a], "reason": "1-to-1 attest"})
        rec_a_rejected = _make_record(
            sha_a, 4431, body="Closes #4409", labels=("release-ejected", "owner-reject"),
            closing_issues=(4409,), reason="blocked_attestor:owner-reject", blocked_attestor=True,
        )
        rec_b_ver = _make_record(
            sha_b, 4857, body=f"<!-- aimba-retroactive-attestation: {att_block} -->",
            labels=("ready-for-release", "no-issue-required"),
        )
        rec_c_ver = _make_record(
            sha_c, 4858, body=f"Refs #4409\nAimba-Combine-With-Commit: {sha_a}",
            labels=("ready-for-release",),
        )
        meta_map = {4431: rec_a_rejected["pr_meta"], 4857: rec_b_ver["pr_meta"], 4858: rec_c_ver["pr_meta"]}
        sha_to_pr = {sha_a: 4431, sha_b: 4857, sha_c: 4858}

        ejected: List[Dict[str, Any]] = []
        bundled = prepare_staging_attested_batch(
            verified_integrated=[rec_b_ver, rec_c_ver],
            raw_commit_shas=[sha_a, sha_b, sha_c],
            already_replayed_shas=set(),
            run_audit_fn=lambda shas, **kw: ([], [dict(rec_a_rejected)] if sha_a in shas else []),
            ejected=ejected,
            batch_state={},
            blocked_attestor_ledger=[rec_a_rejected],
            repo_dir=str(repo),
            repo_name="oahcom/AiMemoryBrainArchitecture",
            get_pr_meta=lambda n: meta_map.get(n),
            resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        bundled_prs = {it["pr_number"] for it in bundled}
        self.assertNotIn(4431, bundled_prs)
        self.assertNotIn(4858, bundled_prs)
        self.assertTrue(any("atomic_unit_blocked_by_unverified_sibling" in str(e.get("reason", "")) for e in ejected))


    def test_blocked_attestor_already_promoted_into_bundled_does_not_poison_same_issue(self) -> None:
        repo, sha_a, sha_b, sha_c = self._build_repo()
        att_block = json.dumps({"version": 1, "attested_commits": [sha_a], "reason": "1-to-1 attest"})
        rec_a_promoted = _make_record(
            sha_a, 4429, body="Closes #4409", labels=("release-ejected",), closing_issues=(4409,),
        )
        rec_a_promoted["attested_by_pr"] = 4857
        rec_a_promoted["verified_via"] = "retroactive_pr_attestation"
        rec_a_ledger = _make_record(
            sha_a, 4429, body="Closes #4409", labels=("release-ejected",), closing_issues=(4409,),
            reason="blocked_attestor:release-ejected", blocked_attestor=True,
        )
        rec_b_ver = _make_record(
            sha_b, 4857, body=f"<!-- aimba-retroactive-attestation: {att_block} -->",
            labels=("ready-for-release", "no-issue-required"),
        )
        rec_c_ver = _make_record(
            sha_c, 4858, body=f"Refs #4409\nAimba-Combine-With-Commit: {sha_a}",
            labels=("ready-for-release",),
        )
        ejected: List[Dict[str, Any]] = []
        bundled = prepare_staging_attested_batch(
            verified_integrated=[rec_a_promoted, rec_b_ver, rec_c_ver],
            raw_commit_shas=[sha_a, sha_b, sha_c],
            already_replayed_shas=set(),
            run_audit_fn=lambda shas, **kw: ([], []),
            ejected=ejected,
            batch_state={},
            blocked_attestor_ledger=[rec_a_ledger],
            repo_dir=str(repo),
            repo_name="oahcom/AiMemoryBrainArchitecture",
            get_pr_meta=lambda n: {4429: rec_a_ledger["pr_meta"], 4857: rec_b_ver["pr_meta"], 4858: rec_c_ver["pr_meta"]}.get(n),
            resolve_pr_num=lambda s: {sha_a: 4429, sha_b: 4857, sha_c: 4858}.get(s),
        )
        self.assertEqual({it["pr_number"] for it in bundled}, {4429, 4857, 4858})
        self.assertEqual(ejected, [])

if __name__ == "__main__":
    unittest.main()
