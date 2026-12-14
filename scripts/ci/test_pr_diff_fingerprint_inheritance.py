#!/usr/bin/env python3
"""Real-Git anti-cheat tests for PR diff_fingerprint inheritance and deadlock breaking."""
from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci import _release_train_diff_fingerprint as fp_mod
from scripts.ci import _release_train_owner_gate_scan_priority as scan_prio
from scripts.ci import release_train_evidence as ev
from scripts.ci import release_train_git_utils as git_utils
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
            attempt_state_path=Path(self._td.name) / "attempts.json",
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
            attempt_state_path=Path(self._td.name) / "attempts.json",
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

        # evaluate_pr_owner_gate MUST NOT return already_passed; without explicit retry it awaits retry (#273),
        # and with explicit /owner-review it triggers Run 2 re-review (#265+#273)
        posted: list[str] = []
        review_calls: list[str] = []
        act_await = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=pr_head_3),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=self.repo,
            run_owner_review_fn=lambda _r, p, **_kw: (
                review_calls.append(str(p["headRefOid"])),
                gate.OwnerReviewOutcome(status="passed", summary="re-reviewed"),
            )[1],
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_await.action, "awaiting_explicit_retry")
        self.assertEqual(review_calls, [])
        self.assertEqual(posted, [])

        act = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=pr_head_3),
            comments=[*comments, _comment("/owner-review")],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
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
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=self.repo,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_same.action, "already_passed")

        # Changed head_sha with legacy no-fp receipt MUST NOT return already_passed; awaits retry then triggers Run 2
        posted: list[str] = []
        act_await = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=[_comment(legacy_receipt)],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=self.repo,
            run_owner_review_fn=lambda *_a, **_kw: gate.OwnerReviewOutcome(status="passed", summary="re-reviewed"),
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_await.action, "awaiting_explicit_retry")
        self.assertEqual(posted, [])

        act_changed = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=[_comment(legacy_receipt), _comment("/owner-review")],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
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

        # P0-3: Owner Gate and auto-merge MUST also reject non-ancestor receipt Fail-Closed
        replay_receipt_r1 = gate.format_owner_gate_receipt(1, replay_sha, "passed", diff_fingerprint=fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1))
        review_calls: list[int] = []
        act_non_anc_await = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=[_comment(replay_receipt_r1)],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=self.repo,
            run_owner_review_fn=lambda *_a, **_kw: (review_calls.append(1), gate.OwnerReviewOutcome(status="passed"))[1],
            post_comment_fn=lambda *_a: None,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_non_anc_await.action, "awaiting_explicit_retry")
        self.assertEqual(review_calls, [])
        act_non_anc = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=[_comment(replay_receipt_r1), _comment("/owner-review")],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=self.repo,
            run_owner_review_fn=lambda *_a, **_kw: (review_calls.append(1), gate.OwnerReviewOutcome(status="passed"))[1],
            post_comment_fn=lambda *_a: None,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_non_anc.action, "reviewed_run2")
        self.assertEqual(review_calls, [1])

        _, err_non_anc = auto_merge._fetch_and_verify_live_comments(
            "oahcom/aimba-release-train",
            101,
            self.pr_head_2,
            trusted_logins=frozenset({"oahcom"}),
            get_comments_fn=lambda _r, _n: [_comment(replay_receipt_r1)],
            repo_root=self.repo,
            base_sha=self.base_2,
        )
        self.assertIsNotNone(err_non_anc)
        self.assertEqual(err_non_anc.status, "refused")

    def test_cap_reached_after_pass_never_auto_bypasses_on_new_business_code(self) -> None:
        # P0-2: run_count == 2 and latest.status == "passed" followed by new business commit MUST NOT auto_bypass
        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        self.assertIsNotNone(fp1)
        (self.repo / "feature.py").write_text("VALUE = 99\\n", encoding="utf-8")
        _git(self.repo, "commit", "-am", "feat: post-cap business change")
        pr_head_3 = _git(self.repo, "rev-parse", "HEAD")

        receipt_r2 = gate.format_owner_gate_receipt(2, self.pr_head_1, "passed", diff_fingerprint=fp1)
        posted: list[str] = []
        review_calls: list[int] = []
        rerun_calls: list[int] = []
        act = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=pr_head_3),
            comments=[_comment(receipt_r2)],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=self.repo,
            run_owner_review_fn=lambda *_a, **_kw: (review_calls.append(1), gate.OwnerReviewOutcome(status="passed"))[1],
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: (rerun_calls.append(1), 0)[1],
        )
        self.assertEqual(act.action, "attempt_already_recorded")
        self.assertEqual(act.run_number, 2)
        self.assertEqual(posted, [])
        self.assertEqual(review_calls, [])
        self.assertEqual(rerun_calls, [])

    def test_on_demand_git_fetch_from_bare_remote_and_unknown_vs_mismatch(self) -> None:
        # P0-1: Set up a real bare remote `origin` and a stale clone missing base_2 & pr_head_2
        bare = Path(self._td.name) / "origin.git"
        _git(Path(self._td.name), "init", "--bare", str(bare))
        _git(bare, "config", "uploadpack.allowReachableSHA1InWant", "true")
        _git(self.repo, "remote", "add", "origin", str(bare))
        # Push initial state (base_1 + pr_head_1) first, then clone stale_clone
        _git(self.repo, "push", "origin", f"{self.base_1}:refs/heads/main", f"{self.pr_head_1}:refs/heads/feat/pr-101")
        stale_clone = Path(self._td.name) / "stale_clone"
        _git(Path(self._td.name), "clone", str(bare), str(stale_clone))

        # Now push updated main (base_2) and PR ref (refs/pull/101/head -> pr_head_2) to bare remote
        _git(self.repo, "push", "origin", f"{self.base_2}:refs/heads/main", f"{self.pr_head_2}:refs/pull/101/head")

        # Confirm stale_clone is missing base_2 and pr_head_2 before on-demand fetch
        self.assertEqual(
            subprocess.run(["git", "-C", str(stale_clone), "cat-file", "-e", f"{self.pr_head_2}^{{commit}}"], capture_output=True).returncode,
            128,
        )

        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        receipt = gate.format_owner_gate_receipt(1, self.pr_head_1, "passed", diff_fingerprint=fp1)
        ev_comment = _make_v2_evidence_comment(self.pr_head_1)
        comments = [_comment(receipt), _comment(ev_comment)]

        # 1) evaluate_pr_owner_gate fetches on demand and inherits already_passed (0 AI calls)
        review_calls: list[int] = []
        act = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=stale_clone,
            run_owner_review_fn=lambda *_a, **_kw: (review_calls.append(1), gate.OwnerReviewOutcome(status="passed"))[1],
            post_comment_fn=lambda *_a: None,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act.action, "already_passed")
        self.assertEqual(review_calls, [])

        # 2) ensure_commits_fetched inside managed_repo_lock does NOT deadlock on another stale clone
        stale_clone_locked = Path(self._td.name) / "stale_clone_locked"
        _git(Path(self._td.name), "clone", "--no-local", "--single-branch", "--branch", "feat/pr-101", str(bare), str(stale_clone_locked))
        self.assertEqual(
            subprocess.run(["git", "-C", str(stale_clone_locked), "cat-file", "-e", f"{self.pr_head_2}^{{commit}}"], capture_output=True).returncode,
            128,
        )
        with git_utils.managed_repo_lock(stale_clone_locked, timeout_seconds=5.0):
            ok_f, reason_f = fp_mod.ensure_commits_fetched(
                stale_clone_locked, [self.base_2, self.pr_head_2, self.pr_head_1], pr_number=101,
            )
        self.assertTrue(ok_f, reason_f)

        # 3) _fetch_and_verify_live_comments & verify_review_evidence succeed on stale clone via on-demand fetch
        stale_clone_am = Path(self._td.name) / "stale_clone_am"
        _git(Path(self._td.name), "clone", "--no-local", "--single-branch", "--branch", "feat/pr-101", str(bare), str(stale_clone_am))
        self.assertEqual(
            subprocess.run(["git", "-C", str(stale_clone_am), "cat-file", "-e", f"{self.pr_head_2}^{{commit}}"], capture_output=True).returncode,
            128,
        )
        items, err = auto_merge._fetch_and_verify_live_comments(
            "oahcom/aimba-release-train",
            101,
            self.pr_head_2,
            trusted_logins=frozenset({"oahcom"}),
            get_comments_fn=lambda _r, _n: comments,
            session_verifier=lambda _m, s: (s == self.pr_head_1, "ok"),
            commit_ts="2026-12-14T00:00:00Z",
            verify_evidence=True,
            repo_root=stale_clone_am,
            base_sha=self.base_2,
        )
        self.assertIsNone(err)
        self.assertIsNotNone(items)

        # 4) Broken remote -> UNKNOWN (transient_error), NEVER folded into mismatch or auto_bypassed
        stale_broken = Path(self._td.name) / "stale_broken"
        _git(Path(self._td.name), "clone", "--no-local", "--single-branch", "--branch", "feat/pr-101", str(bare), str(stale_broken))
        _git(stale_broken, "remote", "set-url", "origin", str(Path(self._td.name) / "missing-remote.git"))

        posted_broken: list[str] = []
        receipt_r2 = gate.format_owner_gate_receipt(2, self.pr_head_1, "passed", diff_fingerprint=fp1)
        act_unknown = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=[_comment(receipt_r2)],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=stale_broken,
            post_comment_fn=lambda _r, _n, body: posted_broken.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_unknown.action, "git_fingerprint_unknown")
        self.assertEqual(act_unknown.status, "transient_error")
        self.assertEqual(posted_broken, [])

        _, err_unknown = auto_merge._fetch_and_verify_live_comments(
            "oahcom/aimba-release-train",
            101,
            self.pr_head_2,
            trusted_logins=frozenset({"oahcom"}),
            get_comments_fn=lambda _r, _n: [_comment(receipt_r2)],
            repo_root=stale_broken,
            base_sha=self.base_2,
        )
        self.assertIsNotNone(err_unknown)
        self.assertEqual(err_unknown.status, "transient_error")

        ok_ev_unk, reason_ev_unk = ev.verify_review_evidence(
            [ev_comment],
            self.pr_head_2,
            session_verifier=lambda _m, _s: (True, "ok"),
            min_schema_version=ev.EVIDENCE_SCHEMA_V2,
            repo_root=stale_broken,
            base_sha=self.base_2,
            pr_number=101,
        )
        self.assertFalse(ok_ev_unk)
        self.assertTrue(reason_ev_unk.startswith("git_fingerprint_unknown:"), reason_ev_unk)

    def test_empty_diff_chmod_and_criss_cross_merge_base_boundaries(self) -> None:
        # P1-2: Deduplicated RECEIPT_RE
        self.assertIs(scan_prio._RECEIPT_RE, fp_mod.RECEIPT_RE)

        # Empty diff -> None (Fail-Closed)
        _git(self.repo, "checkout", "-b", "feat/empty", self.base_1)
        _git(self.repo, "commit", "--allow-empty", "-m", "chore: empty commit")
        empty_head = _git(self.repo, "rev-parse", "HEAD")
        self.assertIsNone(fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.base_1))
        self.assertIsNone(fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, empty_head))

        # chmod +x permission bit change -> distinct fingerprint
        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        _git(self.repo, "checkout", "-b", "feat/chmod", self.pr_head_1)
        os.chmod(self.repo / "feature.py", 0o755)
        _git(self.repo, "add", "feature.py")
        _git(self.repo, "commit", "-m", "chore: chmod +x feature.py")
        chmod_head = _git(self.repo, "rev-parse", "HEAD")
        fp_chmod = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, chmod_head)
        self.assertIsNotNone(fp_chmod)
        self.assertNotEqual(fp1, fp_chmod)

        # Criss-cross multi merge-base -> None (Fail-Closed)
        _git(self.repo, "checkout", "-b", "cc-a", self.base_1)
        (self.repo / "cc_a.txt").write_text("a1\\n", encoding="utf-8")
        _git(self.repo, "add", "cc_a.txt")
        _git(self.repo, "commit", "-m", "cc a1")
        a1 = _git(self.repo, "rev-parse", "HEAD")

        _git(self.repo, "checkout", "-b", "cc-b", self.base_1)
        (self.repo / "cc_b.txt").write_text("b1\\n", encoding="utf-8")
        _git(self.repo, "add", "cc_b.txt")
        _git(self.repo, "commit", "-m", "cc b1")
        b1 = _git(self.repo, "rev-parse", "HEAD")

        _git(self.repo, "checkout", "cc-a")
        _git(self.repo, "merge", "--no-edit", b1)
        a2 = _git(self.repo, "rev-parse", "HEAD")

        _git(self.repo, "checkout", "cc-b")
        _git(self.repo, "merge", "--no-edit", a1)
        b2 = _git(self.repo, "rev-parse", "HEAD")

        all_mb = [ln.strip() for ln in _git(self.repo, "merge-base", "--all", a2, b2).splitlines() if ln.strip()]
        self.assertEqual(len(all_mb), 2)
        self.assertIsNone(fp_mod.compute_pr_diff_fingerprint(self.repo, a2, b2))

    def test_maybe_auto_squash_merge_locked_recheck_uses_fresh_base_sha(self) -> None:
        # P1-1: If baseRefOid drifts while waiting for lock so diff fingerprint changes, locked recheck MUST refuse
        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        receipt = gate.format_owner_gate_receipt(1, self.pr_head_1, "passed", diff_fingerprint=fp1)
        ev_comment = _make_v2_evidence_comment(self.pr_head_1)
        comments = [_comment(receipt), _comment(ev_comment)]

        # Create a drifted base commit that already contains feature.py=2 (so diff against pr_head_2 becomes empty -> None)
        _git(self.repo, "checkout", "-b", "release/drifted", self.pr_head_2)
        (self.repo / "other_drifted.txt").write_text("drifted\\n", encoding="utf-8")
        _git(self.repo, "add", "other_drifted.txt")
        _git(self.repo, "commit", "-m", "chore: drifted base subsuming pr_head_2")
        drifted_base = _git(self.repo, "rev-parse", "HEAD")
        self.assertIsNone(fp_mod.compute_pr_diff_fingerprint(self.repo, drifted_base, self.pr_head_2))

        pr_initial = {
            **_make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
        }
        pr_locked_drifted = {**pr_initial, "baseRefOid": drifted_base}
        pr_fetches = iter([pr_initial, pr_locked_drifted])
        merge_calls: list[Any] = []

        res = auto_merge.maybe_auto_squash_merge(
            "oahcom/aimba-release-train",
            pr_initial,
            comments=comments,
            active_release_branch="release/2026-12-14",
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            required_checks=("ci-check",),
            env={"AIMBA_OWNER_GATE_AUTO_SQUASH_MERGE": "1"},
            session_verifier=lambda _m, s: (s == self.pr_head_1, "ok"),
            get_pr_fn=lambda *_a, **_kw: next(pr_fetches),
            get_comments_fn=lambda *_a, **_kw: comments,
            get_check_runs_fn=lambda *_a, **_kw: [{"name": "ci-check", "status": "completed", "conclusion": "success"}],
            run_merge_fn=lambda *a, **kw: (merge_calls.append((a, kw)), subprocess.CompletedProcess(a[0], 0, "", ""))[1],
        )
        self.assertEqual(res.status, "refused", res.reason)
        self.assertFalse(res.merged)
        self.assertEqual(merge_calls, [])

    def test_gitlink_submodule_ignore_all_and_no_ext_diff_affect_fingerprint(self) -> None:
        # P1-1: .gitmodules with ignore=all + diff.external=/bin/false must NOT mask 160000 gitlink changes
        sub_repo = Path(self._td.name) / "submod"
        sub_repo.mkdir()
        _git(sub_repo, "init", "-b", "main")
        _git(sub_repo, "config", "user.name", "Test Bot")
        _git(sub_repo, "config", "user.email", "test@example.com")
        (sub_repo / "lib.txt").write_text("v1\n", encoding="utf-8")
        _git(sub_repo, "add", "lib.txt")
        _git(sub_repo, "commit", "-m", "sub v1")
        sub_c1 = _git(sub_repo, "rev-parse", "HEAD")
        (sub_repo / "lib.txt").write_text("v2\n", encoding="utf-8")
        _git(sub_repo, "commit", "-am", "sub v2")
        sub_c2 = _git(sub_repo, "rev-parse", "HEAD")

        _git(self.repo, "checkout", "-b", "feat/gitlink", self.base_1)
        (self.repo / ".gitmodules").write_text(
            '[submodule "deps/sub"]\n\tpath = deps/sub\n\turl = ./submod\n\tignore = all\n',
            encoding="utf-8",
        )
        _git(self.repo, "add", ".gitmodules")
        _git(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{sub_c1},deps/sub")
        _git(self.repo, "commit", "-m", "feat: add submodule gitlink v1 with ignore=all")
        head_sub1 = _git(self.repo, "rev-parse", "HEAD")

        _git(self.repo, "config", "submodule.deps/sub.ignore", "all")
        _git(self.repo, "config", "diff.external", "/bin/false")

        _git(self.repo, "update-index", "--cacheinfo", f"160000,{sub_c2},deps/sub")
        _git(self.repo, "commit", "-m", "feat: tamper submodule gitlink to v2")
        head_sub2 = _git(self.repo, "rev-parse", "HEAD")

        fp_sub1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, head_sub1)
        fp_sub2 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, head_sub2)
        self.assertIsNotNone(fp_sub1)
        self.assertIsNotNone(fp_sub2)
        self.assertNotEqual(fp_sub1, fp_sub2)

    def test_symlink_and_special_filename_changes_affect_fingerprint(self) -> None:
        # Symlink (120000) retargeting and filenames containing spaces/newlines must enter fingerprint
        _git(self.repo, "checkout", "-b", "feat/symlink-special", self.base_1)
        os.symlink("target_a", self.repo / "my_link")
        special_dir = self.repo / "dir with space"
        special_dir.mkdir()
        special_file = special_dir / "file\nwith newline.txt"
        special_file.write_text("content-1\n", encoding="utf-8")
        _git(self.repo, "add", "my_link", "dir with space")
        _git(self.repo, "commit", "-m", "feat: add symlink and special filename")
        head_1 = _git(self.repo, "rev-parse", "HEAD")
        fp_1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, head_1)
        self.assertIsNotNone(fp_1)

        os.unlink(self.repo / "my_link")
        os.symlink("target_b", self.repo / "my_link")
        _git(self.repo, "add", "my_link")
        _git(self.repo, "commit", "-m", "feat: retarget symlink")
        head_2 = _git(self.repo, "rev-parse", "HEAD")
        fp_2 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, head_2)
        self.assertIsNotNone(fp_2)
        self.assertNotEqual(fp_1, fp_2)

        special_file.write_text("content-2\n", encoding="utf-8")
        _git(self.repo, "add", "dir with space")
        _git(self.repo, "commit", "-m", "feat: update special filename content")
        head_3 = _git(self.repo, "rev-parse", "HEAD")
        fp_3 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, head_3)
        self.assertIsNotNone(fp_3)
        self.assertNotEqual(fp_2, fp_3)

    def test_locked_timeout_budget_propagation_and_exhaustion(self) -> None:
        # P1-2: _fetch_and_verify_live_comments deducts get_comments_fn elapsed time and propagates remaining timeout
        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        receipt = gate.format_owner_gate_receipt(1, self.pr_head_1, "passed", diff_fingerprint=fp1)
        ev_comment = _make_v2_evidence_comment(self.pr_head_1)
        comments = [_comment(receipt), _comment(ev_comment)]

        seen_timeouts: dict[str, float | None] = {}
        orig_receipt_check = auto_merge.check_pr_receipt_inheritance
        orig_ev_verify = auto_merge.verify_review_evidence

        def _spy_receipt(*args: Any, **kwargs: Any) -> tuple[str, str]:
            seen_timeouts["receipt"] = kwargs.get("timeout")
            return orig_receipt_check(*args, **kwargs)

        def _spy_evidence(*args: Any, **kwargs: Any) -> tuple[bool, str]:
            seen_timeouts["evidence"] = kwargs.get("timeout")
            return orig_ev_verify(*args, **kwargs)

        def _slow_comments(_r: str, _n: int, **_kw: Any) -> list[dict[str, Any]]:
            time.sleep(0.05)
            return comments

        with (
            mock.patch.object(auto_merge, "check_pr_receipt_inheritance", side_effect=_spy_receipt),
            mock.patch.object(auto_merge, "verify_review_evidence", side_effect=_spy_evidence),
        ):
            items, err = auto_merge._fetch_and_verify_live_comments(
                "oahcom/aimba-release-train",
                101,
                self.pr_head_2,
                trusted_logins=frozenset({"oahcom"}),
                get_comments_fn=_slow_comments,
                session_verifier=lambda _m, s: (s == self.pr_head_1, "ok"),
                commit_ts="2026-12-14T00:00:00Z",
                verify_evidence=True,
                locked_timeout=2.5,
                repo_root=self.repo,
                base_sha=self.base_2,
            )
        self.assertIsNone(err)
        self.assertIsNotNone(items)
        self.assertIsNotNone(seen_timeouts.get("receipt"))
        self.assertIsNotNone(seen_timeouts.get("evidence"))
        assert seen_timeouts["receipt"] is not None and seen_timeouts["evidence"] is not None
        self.assertGreater(seen_timeouts["receipt"], 0.0)
        self.assertLess(seen_timeouts["receipt"], 2.5)
        self.assertGreater(seen_timeouts["evidence"], 0.0)
        self.assertLessEqual(seen_timeouts["evidence"], seen_timeouts["receipt"])

        # When get_comments_fn consumes the entire locked_timeout budget, return transient_error without running git
        def _exhausting_comments(_r: str, _n: int, **_kw: Any) -> list[dict[str, Any]]:
            time.sleep(0.08)
            return comments

        with (
            mock.patch.object(auto_merge, "check_pr_receipt_inheritance") as mock_rcpt,
            mock.patch.object(auto_merge, "verify_review_evidence") as mock_ev,
        ):
            items_exp, err_exp = auto_merge._fetch_and_verify_live_comments(
                "oahcom/aimba-release-train",
                101,
                self.pr_head_2,
                trusted_logins=frozenset({"oahcom"}),
                get_comments_fn=_exhausting_comments,
                session_verifier=lambda _m, s: (s == self.pr_head_1, "ok"),
                commit_ts="2026-12-14T00:00:00Z",
                verify_evidence=True,
                locked_timeout=0.04,
                repo_root=self.repo,
                base_sha=self.base_2,
            )
        self.assertIsNone(items_exp)
        self.assertIsNotNone(err_exp)
        self.assertEqual(err_exp.status, "transient_error")
        self.assertIn("locked timeout budget exhausted", err_exp.reason)
        mock_rcpt.assert_not_called()
        mock_ev.assert_not_called()

        # Direct zero-timeout inheritance checks immediately return unknown
        st_r, _ = fp_mod.check_pr_receipt_inheritance(
            self.repo, base_sha=self.base_2, head_sha=self.pr_head_2,
            receipt_head=self.pr_head_1, receipt_fp=fp1, timeout=0.0,
        )
        st_e, _ = fp_mod.check_pr_evidence_inheritance(
            self.repo, base_sha=self.base_2, head_sha=self.pr_head_2,
            evidence_head=self.pr_head_1, timeout=0.0,
        )
        self.assertEqual(st_r, "unknown")
        self.assertEqual(st_e, "unknown")

    def test_multi_comment_unknown_evidence_not_masked_by_prior_invalid_comment(self) -> None:
        # P2-1: Invalid newer comment must NOT mask git_fingerprint_unknown from an older valid V2 evidence comment
        bare = Path(self._td.name) / "origin_p21.git"
        _git(Path(self._td.name), "init", "--bare", str(bare))
        _git(self.repo, "remote", "add", "origin_p21", str(bare))
        _git(self.repo, "push", "origin_p21", f"{self.base_1}:refs/heads/main", f"{self.pr_head_1}:refs/heads/feat/pr-101")
        stale_broken = Path(self._td.name) / "stale_broken_p21"
        _git(Path(self._td.name), "clone", "--no-local", "--single-branch", "--branch", "feat/pr-101", str(bare), str(stale_broken))
        _git(stale_broken, "remote", "set-url", "origin", str(Path(self._td.name) / "missing-p21.git"))

        valid_old_ev = _make_v2_evidence_comment(self.pr_head_1)
        invalid_newer_ev = ev.render_review_evidence_marker({
            "schema_version": 2,
            "head_sha": self.pr_head_2,
            "verdict": "REJECT",
            "worker_session": "11111111-1111-4111-8111-111111111111",
            "reviewer_1": "22222222-2222-4222-8222-222222222222",
            "reviewer_2": "33333333-3333-4333-8333-333333333333",
        })

        ok, reason = ev.verify_review_evidence(
            [valid_old_ev, invalid_newer_ev],
            self.pr_head_2,
            session_verifier=lambda _m, _s: (True, "ok"),
            min_schema_version=ev.EVIDENCE_SCHEMA_V2,
            repo_root=stale_broken,
            base_sha=self.base_2,
            pr_number=101,
        )
        self.assertFalse(ok)
        self.assertTrue(reason.startswith("git_fingerprint_unknown:"), reason)

        # End-to-end via _fetch_and_verify_live_comments: must yield transient_error, NOT refused
        exact_receipt = gate.format_owner_gate_receipt(1, self.pr_head_2, "passed")
        _, err = auto_merge._fetch_and_verify_live_comments(
            "oahcom/aimba-release-train",
            101,
            self.pr_head_2,
            trusted_logins=frozenset({"oahcom"}),
            get_comments_fn=lambda _r, _n: [_comment(exact_receipt), _comment(valid_old_ev), _comment(invalid_newer_ev)],
            session_verifier=lambda _m, _s: (True, "ok"),
            commit_ts="2026-12-14T00:00:00Z",
            verify_evidence=True,
            repo_root=stale_broken,
            base_sha=self.base_2,
        )
        self.assertIsNotNone(err)
        self.assertEqual(err.status, "transient_error", err.reason)

    def test_force_push_unreachable_old_head_non_shallow_returns_mismatch(self) -> None:
        # P2-2: In a non-shallow repo where base & head are local, an unreachable force-pushed old head is deterministic mismatch
        bare = Path(self._td.name) / "origin_fp.git"
        _git(Path(self._td.name), "init", "--bare", str(bare))
        _git(bare, "config", "uploadpack.allowReachableSHA1InWant", "true")
        _git(self.repo, "remote", "add", "origin_fp", str(bare))

        # Create force-pushed replacement commit on feat/pr-101-force (does NOT descend from pr_head_1)
        _git(self.repo, "checkout", "-b", "feat/pr-101-force", self.base_2)
        (self.repo / "feature.py").write_text("VALUE = 42\n", encoding="utf-8")
        _git(self.repo, "commit", "-am", "feat: force-pushed rewrite")
        pr_head_force = _git(self.repo, "rev-parse", "HEAD")

        # Push ONLY main (base_2) and force-pushed PR head (pr_head_force) — pr_head_1 is never pushed (simulates GC/force-push)
        _git(self.repo, "push", "origin_fp", f"{self.base_2}:refs/heads/main", f"{pr_head_force}:refs/pull/101/head")

        non_shallow = Path(self._td.name) / "non_shallow_clone"
        _git(Path(self._td.name), "clone", "--no-local", str(bare), str(non_shallow))
        self.assertEqual(_git(non_shallow, "rev-parse", "--is-shallow-repository"), "false")

        fp1 = fp_mod.compute_pr_diff_fingerprint(self.repo, self.base_1, self.pr_head_1)
        st_r, reason_r = fp_mod.check_pr_receipt_inheritance(
            non_shallow,
            base_sha=self.base_2,
            head_sha=pr_head_force,
            receipt_head=self.pr_head_1,
            receipt_fp=fp1,
            pr_number=101,
        )
        self.assertEqual(st_r, "mismatch", reason_r)
        self.assertEqual(reason_r, "old_head_unreachable_non_shallow")

        st_e, reason_e = fp_mod.check_pr_evidence_inheritance(
            non_shallow,
            base_sha=self.base_2,
            head_sha=pr_head_force,
            evidence_head=self.pr_head_1,
            pr_number=101,
        )
        self.assertEqual(st_e, "mismatch", reason_e)
        self.assertEqual(reason_e, "old_head_unreachable_non_shallow")

        # Owner gate breaks out of deadlock and triggers Run 2 re-review instead of looping in transient_error
        old_receipt = gate.format_owner_gate_receipt(1, self.pr_head_1, "passed", diff_fingerprint=fp1)
        posted: list[str] = []
        act_await = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=pr_head_force),
            comments=[_comment(old_receipt)],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=non_shallow,
            run_owner_review_fn=lambda *_a, **_kw: gate.OwnerReviewOutcome(status="passed", summary="re-reviewed"),
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_await.action, "awaiting_explicit_retry")
        self.assertEqual(posted, [])
        act = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=pr_head_force),
            comments=[_comment(old_receipt), _comment("/owner-review")],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=non_shallow,
            run_owner_review_fn=lambda *_a, **_kw: gate.OwnerReviewOutcome(status="passed", summary="re-reviewed"),
            post_comment_fn=lambda _r, _n, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act.action, "reviewed_run2")
        self.assertEqual(len(posted), 1)

        # Safety boundary: in a shallow clone, unreachable old head MUST remain unknown (Fail-Closed)
        shallow_clone = Path(self._td.name) / "shallow_clone"
        _git(Path(self._td.name), "clone", "--depth", "1", "--branch", "main", f"file://{bare}", str(shallow_clone))
        self.assertEqual(_git(shallow_clone, "rev-parse", "--is-shallow-repository"), "true")
        st_sh, reason_sh = fp_mod.check_pr_receipt_inheritance(
            shallow_clone,
            base_sha=self.base_2,
            head_sha=pr_head_force,
            receipt_head=self.pr_head_1,
            receipt_fp=fp1,
            pr_number=101,
        )
        self.assertEqual(st_sh, "unknown", reason_sh)

    def test_passed_receipt_rereview_deadline_exhausted_returns_transient_rollback(self) -> None:
        # P1-1: PreDispatchBudgetExhaustedError in latest.status=="passed" re-review branch must return transient_rollback (is_bug=False)
        old_receipt = gate.format_owner_gate_receipt(1, self.pr_head_1, "passed", diff_fingerprint="0" * 32)
        review_calls: list[int] = []
        act = gate.evaluate_pr_owner_gate(
            "oahcom/aimba-release-train",
            _make_pr(101, base_sha=self.base_2, head_sha=self.pr_head_2),
            comments=[_comment(old_receipt), _comment("/owner-review")],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=Path(self._td.name) / "attempts.json",
            repo_root=self.repo,
            cycle_deadline=100.0,
            clock_fn=lambda: 100.0,
            run_owner_review_fn=lambda *_a, **_kw: (review_calls.append(1), gate.OwnerReviewOutcome(status="passed", summary="ok"))[1],
            post_comment_fn=lambda *_a, **_kw: None,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(review_calls, [])
        self.assertEqual(act.verdict_classification, "transient_rollback")
        self.assertFalse(act.is_bug)
        self.assertEqual(act.status, "transient_rolled_back")
        self.assertEqual(act.run_number, 1)

    def test_run_git_cmd_injects_safe_flags_and_uses_signal_guard(self) -> None:
        # P1-3: _run_git_cmd injects _SAFE_GIT_CONFIG_FLAGS and routes through signal guard
        from scripts.ci.release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS
        from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard

        seen_argvs: list[list[str]] = []
        orig_cancellable = fp_mod.run_cancellable_subprocess

        def _spy_cancellable(argv, **kwargs):
            seen_argvs.append(list(argv))
            return orig_cancellable(argv, **kwargs)

        with ShutdownSignalGuard(install_handlers=False) as guard:
            with mock.patch.object(fp_mod, "run_cancellable_subprocess", side_effect=_spy_cancellable):
                fp_val, fp_err = fp_mod.compute_pr_diff_fingerprint_result(self.repo, self.base_1, self.pr_head_1)
                self.assertIsNone(fp_err)
                self.assertTrue(fp_val)
                self.assertTrue(fp_mod.is_git_ancestor_tri(self.repo, self.pr_head_1, self.pr_head_2))
            self.assertTrue(seen_argvs)
            for argv in seen_argvs:
                self.assertEqual(argv[: 1 + len(_SAFE_GIT_CONFIG_FLAGS)], ["git", *_SAFE_GIT_CONFIG_FLAGS])
            guard.request_cancel()
            with self.assertRaises(RunCancelledError):
                fp_mod.is_git_ancestor_tri(self.repo, self.pr_head_1, self.pr_head_2)


if __name__ == "__main__":
    unittest.main()
