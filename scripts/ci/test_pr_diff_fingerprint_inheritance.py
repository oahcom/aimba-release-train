#!/usr/bin/env python3
"""Real-Git anti-cheat tests for PR diff_fingerprint inheritance and deadlock breaking."""
from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci import _release_train_diff_fingerprint as fp_mod
from scripts.ci import release_train_evidence as ev
from scripts.ci import release_train_pr_owner_gate as gate


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> str:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Bot")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "shared.txt").write_text("base-shared\n", encoding="utf-8")
    (repo / "feature.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "chore: initial main commit")
    return _git(repo, "rev-parse", "HEAD")


def _make_v2_evidence_comment(head_sha: str) -> str:
    r1_reply = "All checks verified cleanly.\nFINAL_VERDICT: APPROVE"
    r2_reply = "Independent review confirms correctness.\nFINAL_VERDICT: APPROVE"
    payload = {
        "schema_version": 2,
        "head_sha": head_sha,
        "verdict": "APPROVE_2X",
        "worker_session": "11111111-1111-4111-8111-111111111111",
        "reviewer_1": "22222222-2222-4222-8222-222222222222",
        "reviewer_2": "33333333-3333-4333-8333-333333333333",
        "reviewer_1_prompt_sha256": hashlib.sha256(f"r1:{head_sha}".encode()).hexdigest(),
        "reviewer_2_prompt_sha256": hashlib.sha256(f"r2:{head_sha}".encode()).hexdigest(),
        "reviewer_1_reply": r1_reply,
        "reviewer_2_reply": r2_reply,
        "reviewer_1_reply_sha256": hashlib.sha256(r1_reply.encode()).hexdigest(),
        "reviewer_2_reply_sha256": hashlib.sha256(r2_reply.encode()).hexdigest(),
    }
    return ev.render_review_evidence_marker(payload)


def _make_pr(number: int, *, base_sha: str, head_sha: str) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"fix: PR #{number}",
        "body": "Test PR body",
        "state": "OPEN",
        "createdAt": "2026-12-14T00:00:00Z",
        "baseRefName": "release/2026-12-14",
        "baseRefOid": base_sha,
        "headRefName": f"feat/pr-{number}",
        "headRefOid": head_sha,
        "isDraft": False,
        "isCrossRepository": False,
        "author": {"login": "oahcom"},
        "labels": [{"name": "ready-for-release"}],
    }


def _comment(body: str, *, login: str = "oahcom", created_at: str = "2026-12-14T01:00:00Z") -> dict[str, Any]:
    return {"author": {"login": login}, "body": body, "createdAt": created_at}


class TestPRDiffFingerprintInheritance(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.repo = Path(self._td.name) / "repo"
        self.repo.mkdir()
        self.base_1 = _init_repo(self.repo)

        # Create PR branch with business change
        _git(self.repo, "checkout", "-b", "feat/pr-101")
        (self.repo / "feature.py").write_text("VALUE = 2\n", encoding="utf-8")
        _git(self.repo, "commit", "-am", "feat: update feature value to 2")
        self.pr_head_1 = _git(self.repo, "rev-parse", "HEAD")

        # Advance main with an unrelated file
        _git(self.repo, "checkout", "main")
        (self.repo / "unrelated.txt").write_text("main-advance\n", encoding="utf-8")
        _git(self.repo, "add", "unrelated.txt")
        _git(self.repo, "commit", "-m", "chore: unrelated main update")
        self.base_2 = _git(self.repo, "rev-parse", "HEAD")

        # Pure update-branch (merge main into PR branch with zero business edits)
        _git(self.repo, "checkout", "feat/pr-101")
        _git(self.repo, "merge", "--no-edit", "main")
        self.pr_head_2 = _git(self.repo, "rev-parse", "HEAD")
        self.assertNotEqual(self.pr_head_1, self.pr_head_2)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_pure_update_branch_inherits_receipt_and_v2_evidence(self) -> None:
        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        fp2 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_2, self.pr_head_2)
        fp1_against_base2 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_2, self.pr_head_1)
        self.assertIsNotNone(fp1)
        self.assertEqual(len(fp1 or ""), 32)
        self.assertEqual(fp1, fp2)
        self.assertEqual(fp1, fp1_against_base2)

        # Run 1 posts receipt with fp=<fp1>
        posted: list[str] = []
        act1 = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_1, head_sha=self.pr_head_1),
            comments=[],
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            run_owner_review_fn=lambda *_a, **_kw: gate.OwnerReviewOutcome(status="passed", summary="ok"),
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act1.action, "reviewed_run1")
        self.assertEqual(len(posted), 1)
        self.assertIn(f"fp={fp1}", posted[0])

        # After pure update-branch to pr_head_2, evaluate_pr_owner_gate inherits passed receipt (0 AI calls)
        review_calls: list[int] = []
        ev_comment = _make_v2_evidence_comment(self.pr_head_1)
        comments = [_comment(posted[0]), _comment(ev_comment)]
        act2 = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            run_owner_review_fn=lambda *_a, **_kw: (review_calls.append(1), gate.OwnerReviewOutcome(status="passed"))[1],
            post_comment_fn=lambda *_a: None,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act2.action, "already_passed")
        self.assertEqual(review_calls, [])

        # _fetch_and_verify_live_comments accepts inherited receipt + inherited V2 evidence
        verified_shas: list[str] = []

        def _strict_verifier(_ev_map: dict[str, str], sha: str) -> tuple[bool, str]:
            verified_shas.append(sha)
            return (sha == self.pr_head_1), ("ok" if sha == self.pr_head_1 else f"unexpected sha {sha}")

        items, err = auto_merge._fetch_and_verify_live_comments(
            "oahcom/aimba-release-train",
            101,
            self.pr_head_2,
            trusted_logins=frozenset({"oahcom"}),
            get_comments_fn=lambda _r, _n: comments,
            session_verifier=_strict_verifier,
            commit_ts="2026-12-14T00:00:00Z",
            verify_evidence=True,
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertIsNone(err)
        self.assertIsNotNone(items)
        self.assertEqual(verified_shas, [self.pr_head_1])

        # Direct verify_review_evidence passes with repo_root+base_sha, stays Fail-Closed without them
        ok_inherit, reason_inherit = ev.verify_review_evidence(
            [ev_comment],
            self.pr_head_2,
            session_verifier=_strict_verifier,
            min_schema_version=ev.EVIDENCE_SCHEMA_V2,
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertTrue(ok_inherit, reason_inherit)

        ok_no_repo, _ = ev.verify_review_evidence(
            [ev_comment],
            self.pr_head_2,
            session_verifier=_strict_verifier,
            min_schema_version=ev.EVIDENCE_SCHEMA_V2,
        )
        self.assertFalse(ok_no_repo)

    def test_business_code_change_breaks_deadlock_and_rejects_stale_evidence(self) -> None:
        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        self.assertIsNotNone(fp1)

        # Modify business code on PR branch
        (self.repo / "feature.py").write_text("VALUE = 3\n", encoding="utf-8")
        _git(self.repo, "commit", "-am", "feat: change business logic to 3")
        pr_head_3 = _git(self.repo, "rev-parse", "HEAD")

        fp3 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_2, pr_head_3)
        self.assertIsNotNone(fp3)
        self.assertNotEqual(fp1, fp3)

        old_receipt = gate.format_owner_gate_receipt(1, self.pr_head_1, "passed", diff_fingerprint=fp1)
        old_ev = _make_v2_evidence_comment(self.pr_head_1)
        comments = [_comment(old_receipt), _comment(old_ev)]

        # evaluate_pr_owner_gate MUST NOT return already_passed; must trigger Run 2 re-review
        posted: list[str] = []
        review_calls: list[str] = []
        act = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=pr_head_3),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            run_owner_review_fn=lambda _r, p, **_kw: (
                review_calls.append(str(p["headRefOid"])),
                gate.OwnerReviewOutcome(status="passed", summary="re-reviewed"),
            )[1],
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act.action, "reviewed_run2")
        self.assertEqual(act.run_number, 2)
        self.assertEqual(review_calls, [pr_head_3])
        self.assertEqual(len(posted), 1)
        self.assertIn(f"run=2/2 head={pr_head_3} status=passed fp={fp3}", posted[0])

        # _fetch_and_verify_live_comments refuses stale receipt
        _, live_err = auto_merge._fetch_and_verify_live_comments(
            "oahcom/aimba-release-train",
            101,
            pr_head_3,
            trusted_logins=frozenset({"oahcom"}),
            get_comments_fn=lambda _r, _n: comments,
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertIsNotNone(live_err)
        self.assertEqual(live_err.status, "refused")

        # Old AIMBA_REVIEW_EVIDENCE is Fail-Closed rejected
        ok_ev, _ = ev.verify_review_evidence(
            [old_ev],
            pr_head_3,
            session_verifier=lambda _m, _s: (True, "ok"),
            min_schema_version=ev.EVIDENCE_SCHEMA_V2,
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertFalse(ok_ev)

    def test_legacy_receipt_without_fp_breaks_deadlock_on_head_change(self) -> None:
        legacy_receipt = gate.format_owner_gate_receipt(1, self.pr_head_1, "passed")
        self.assertNotIn("fp=", legacy_receipt)
        parsed = gate.parse_trusted_receipts([_comment(legacy_receipt)], trusted_logins=frozenset({"oahcom"}))
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].fp, "")

        # Same head_sha still returns already_passed
        act_same = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_1, head_sha=self.pr_head_1),
            comments=[_comment(legacy_receipt)],
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_same.action, "already_passed")

        # Changed head_sha with legacy no-fp receipt MUST NOT return already_passed; triggers Run 2
        posted: list[str] = []
        act_changed = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=[_comment(legacy_receipt)],
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            run_owner_review_fn=lambda *_a, **_kw: gate.OwnerReviewOutcome(status="passed", summary="re-reviewed"),
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_changed.action, "reviewed_run2")
        self.assertEqual(len(posted), 1)
        fp2 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_2, self.pr_head_2)
        self.assertIn(f"fp={fp2}", posted[0])

        # _fetch_and_verify_live_comments refuses legacy no-fp receipt when head changed
        _, live_err = auto_merge._fetch_and_verify_live_comments(
            "oahcom/aimba-release-train",
            101,
            self.pr_head_2,
            trusted_logins=frozenset({"oahcom"}),
            get_comments_fn=lambda _r, _n: [_comment(legacy_receipt)],
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertIsNotNone(live_err)
        self.assertEqual(live_err.status, "refused")

    def test_non_ancestor_and_tampered_provenance_fail_closed(self) -> None:
        # Parallel branch with identical diff content (same fp, NOT an ancestor of pr_head_2)
        _git(self.repo, "checkout", "-b", "feat/parallel-replay", self.base_1)
        (self.repo / "feature.py").write_text("VALUE = 2\n", encoding="utf-8")
        _git(self.repo, "commit", "-am", "feat: identical change on unrelated branch")
        replay_sha = _git(self.repo, "rev-parse", "HEAD")

        self.assertEqual(
            fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_2, replay_sha),
            fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_2, self.pr_head_2),
        )
        self.assertFalse(fp_mod.is_git_ancestor(self.repo, replay_sha, self.pr_head_2))

        ok_replay, _ = ev.verify_review_evidence(
            [_make_v2_evidence_comment(replay_sha)],
            self.pr_head_2,
            session_verifier=lambda _m, _s: (True, "ok"),
            min_schema_version=ev.EVIDENCE_SCHEMA_V2,
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertFalse(ok_replay)

        # Real ancestor with tampered provenance MUST still be rejected Fail-Closed
        ok_tampered, reason_tampered = ev.verify_review_evidence(
            [_make_v2_evidence_comment(self.pr_head_1)],
            self.pr_head_2,
            session_verifier=lambda _m, _s: (False, "HMAC signature mismatch"),
            min_schema_version=ev.EVIDENCE_SCHEMA_V2,
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertFalse(ok_tampered)
        self.assertIn("HMAC signature mismatch", reason_tampered)


if __name__ == "__main__":
    unittest.main()
