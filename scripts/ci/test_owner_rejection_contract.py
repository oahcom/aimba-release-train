"""Behavior-contract tests for owner_rejection (rejection scope parsing, validation, metadata, formatting)."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.ci import owner_rejection as orej


class TestOwnerRejectionContract(unittest.TestCase):
    def test_parse_rejection_scope_pr_list_batch_and_invalid(self) -> None:
        prs, batch_block, err = orej.parse_rejection_scope("#101, #102", verdict="REJECT", expected_owner="B")
        self.assertEqual(prs, (101, 102))
        self.assertFalse(batch_block)
        self.assertEqual(err, "OK")

        prs_b, batch_b, err_b = orej.parse_rejection_scope("BATCH_BLOCK", verdict="REJECT", expected_owner="B")
        self.assertEqual(prs_b, ())
        self.assertTrue(batch_b)
        self.assertEqual(err_b, "OK")

        prs_ok, batch_ok, err_ok = orej.parse_rejection_scope("none", verdict="APPROVE", expected_owner="B")
        self.assertEqual(prs_ok, ())
        self.assertFalse(batch_ok)
        self.assertEqual(err_ok, "OK")

        # REJECT with none must fail closed
        prs_bad, _b, err_bad = orej.parse_rejection_scope("none", verdict="REJECT", expected_owner="B")
        self.assertIsNone(prs_bad)
        self.assertNotEqual(err_bad, "OK")

    def test_validate_rejection_decision_and_extract_metadata(self) -> None:
        approvals = (
            SimpleNamespace(
                owner="B", verdict="REJECT", rejected_prs=(102,), batch_block=False,
                summary="regression in #102", session_id="sid-b", release_sha="a" * 40,
            ),
            SimpleNamespace(
                owner="C", verdict="APPROVE", rejected_prs=(), batch_block=False,
                summary="ok", session_id="sid-c", release_sha="a" * 40,
            ),
        )
        decision = SimpleNamespace(
            approved=False, approvals=approvals, rejected_owners=("B",),
            rejected_prs=(102,), batch_blocked=False, reason="Owner B rejected #102",
        )
        meta = orej.extract_owner_rejection_metadata(decision)
        self.assertIn(102, meta)
        self.assertEqual(meta[102]["owner_id"], "B")

        valid_prs, is_blocked = orej.validate_rejection_decision(
            decision, active_pr_numbers=[101, 102, 103]
        )
        self.assertFalse(is_blocked)
        self.assertEqual(valid_prs, (102,))

        blocked_approvals = (
            SimpleNamespace(
                owner="B", verdict="REJECT", rejected_prs=(), batch_block=True,
                summary="batch blocked", session_id="sid-b", release_sha="a" * 40,
            ),
        )
        blocked_dec = SimpleNamespace(
            approved=False, approvals=blocked_approvals, rejected_owners=("B",),
            rejected_prs=(), batch_block=True, reason="batch blocked",
        )
        valid_prs2, is_blocked2 = orej.validate_rejection_decision(
            blocked_dec, active_pr_numbers=[101, 102]
        )
        self.assertTrue(is_blocked2)
        self.assertEqual(valid_prs2, ())

    def test_format_integrated_pr_rejection_comment_contains_owner_and_sha(self) -> None:
        comment = orej.format_integrated_pr_rejection_comment(
            102, owner_id="B", verdict_summary="null deref",
            session_id="sid-123", today_branch="release/2026-12-16", release_sha="a" * 40,
        )
        self.assertIn("102", comment)
        self.assertIn("B", comment)
        self.assertIn("null deref", comment)

    def test_isolate_and_replay_remaining_prs_cascade_conflict(self) -> None:
        def _git(cwd: Path, *args: str) -> str:
            return subprocess.check_output(["git", *args], cwd=str(cwd), text=True).strip()

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "Test")
            (repo / "shared.txt").write_text("line1\n", encoding="utf-8")
            (repo / "other.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            # PR #101 modifies shared.txt; PR #102 depends on PR #101's line in shared.txt
            _git(repo, "checkout", "-b", "pr-chain", base_sha)
            (repo / "shared.txt").write_text("line1\nfrom-101\n", encoding="utf-8")
            _git(repo, "add", "shared.txt")
            _git(repo, "commit", "-m", "pr101")
            sha101 = _git(repo, "rev-parse", "HEAD")

            (repo / "shared.txt").write_text("line1\nfrom-101\nfrom-102\n", encoding="utf-8")
            _git(repo, "add", "shared.txt")
            _git(repo, "commit", "-m", "pr102")
            sha102 = _git(repo, "rev-parse", "HEAD")

            # PR #103 touches independent other.txt from base
            _git(repo, "checkout", "-b", "pr-103", base_sha)
            (repo / "other.txt").write_text("base\nfrom-103\n", encoding="utf-8")
            _git(repo, "add", "other.txt")
            _git(repo, "commit", "-m", "pr103")
            sha103 = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "main")

            cands = [
                SimpleNamespace(pr_number=101, sha=sha101, is_open_pr=False),
                SimpleNamespace(pr_number=102, sha=sha102, is_open_pr=False),
                SimpleNamespace(pr_number=103, sha=sha103, is_open_pr=False),
            ]
            commit_map = {101: [sha101], 102: [sha102], 103: [sha103]}
            resolver = lambda _rd, cand, _base, **_kw: (commit_map[cand.pr_number], None)

            # Fail-Closed mode (cascade_skipped_out=None): isolating #101 raises ReplayConflictError on #102
            with self.assertRaises(orej.ReplayConflictError) as ctx:
                orej.isolate_and_replay_remaining_prs(
                    cands,
                    rejected_prs=[101],
                    base_sha=base_sha,
                    staging_branch="release-staging/test",
                    repo_dir=str(repo),
                    resolve_candidate_commits=resolver,
                )
            self.assertEqual(ctx.exception.rejected_prs, (101,))
            self.assertEqual(ctx.exception.conflict_chain[0]["pr_number"], 102)

            # Cascade-skip mode: skips conflicting #102, replays independent #103 cleanly
            skipped: list[dict] = []
            new_sha, replayed = orej.isolate_and_replay_remaining_prs(
                cands,
                rejected_prs=[101],
                base_sha=base_sha,
                staging_branch="release-staging/test",
                repo_dir=str(repo),
                resolve_candidate_commits=resolver,
                cascade_skipped_out=skipped,
            )
            self.assertEqual([c.pr_number for c in replayed], [103])
            self.assertEqual(len(skipped), 1)
            self.assertEqual(skipped[0]["pr_number"], 102)
            self.assertEqual(skipped[0]["stage"], "owner_reject_cascade")
            self.assertNotEqual(new_sha, base_sha)
            self.assertEqual(_git(repo, "symbolic-ref", "--short", "HEAD"), "main")


if __name__ == "__main__":
    unittest.main()
