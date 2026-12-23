"""Unit and real-git fail-closed tests for verified PR body retroactive attestation fallback (Issue #456)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci._release_train_diff_fingerprint import format_owner_gate_receipt
from scripts.ci._release_train_attestation_helpers import (
    _collect_verified_attestors,
    _extract_verified_attestor_pr_body,
    _resolve_attestor_commits,
    has_retroactive_attestation_marker,
    parse_retroactive_attestation_commits,
)
from scripts.ci.release_train_integration import audit_integrated_commits
from scripts.ci.test_git_gh_helpers_support import (
    commit_files,
    init_git_repo,
    make_attestation_block,
    run_git,
)

REPO = "oahcom/AiMemoryBrainArchitecture"
BRANCH = "release/2026-12-23"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest().lower()


def _make_verified_item(
    pr_number: int,
    merge_sha: str,
    *,
    head_sha: Optional[str] = None,
    commit_message: str = "",
    pr_body: str = "",
    verified_pr_body_sha256: Optional[str] = None,
    verified_head_sha: Optional[str] = None,
    verified_for_head_ref_oid: Optional[str] = None,
    review_evidence: Optional[Dict[str, Any]] = None,
    include_review_evidence: bool = True,
) -> Dict[str, Any]:
    eff_head = head_sha if head_sha is not None else ("1" * 40)
    ev: Optional[Dict[str, Any]] = None
    if include_review_evidence:
        if review_evidence is not None:
            ev = dict(review_evidence)
        else:
            ev = {
                "verified_head_sha": verified_head_sha if verified_head_sha is not None else eff_head,
            }
            if verified_pr_body_sha256 is not None:
                ev["verified_pr_body_sha256"] = verified_pr_body_sha256
            if verified_for_head_ref_oid is not None:
                ev["verified_for_head_ref_oid"] = verified_for_head_ref_oid
    item: Dict[str, Any] = {
        "pr_number": pr_number,
        "commit": {"sha": merge_sha, "message": commit_message},
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "mergedAt": "2026-12-23T05:30:11Z",
            "baseRefName": BRANCH,
            "headRefOid": eff_head,
            "mergeCommit": {"oid": merge_sha},
            "body": pr_body,
            "labels": [],
            "comments": [],
        },
    }
    if ev is not None:
        item["review_evidence"] = ev
    return item


class VerifiedPrBodyAttestationFallbackUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target_a = "a" * 40
        self.target_b = "b" * 40
        self.merge_sha = "c" * 40
        self.head_sha = "d" * 40
        self.att_a = make_attestation_block([self.target_a], reason="attest target A")
        self.att_b = make_attestation_block([self.target_b], reason="attest target B")
        self.squashed_msg_without_marker = (
            "docs(attestation): retroactive attestation for #4427 (#4538)\n\n"
            "* docs(attestation): retroactive attestation for #4427\n"
            "* chore(ci): retrigger owner gate after transient dispatch failure\n"
        )

    def test_verified_pr_body_fallback_succeeds_when_commit_message_dropped_marker(self) -> None:
        pr_body = f"Refs #1175\n\n{self.att_a}\n"
        item = _make_verified_item(
            4538,
            self.merge_sha,
            head_sha=self.head_sha,
            commit_message=self.squashed_msg_without_marker,
            pr_body=pr_body,
            verified_pr_body_sha256=_sha256(pr_body),
        )
        attestors = _collect_verified_attestors([item])
        self.assertEqual(attestors, [(4538, self.merge_sha, frozenset({self.target_a}))])

    def test_verified_pr_body_fallback_with_rebased_verified_for_head_ref_oid(self) -> None:
        pr_body = f"Refs #1175\n\n{self.att_a}\n"
        item = _make_verified_item(
            4538,
            self.merge_sha,
            head_sha=self.head_sha,
            commit_message=self.squashed_msg_without_marker,
            pr_body=pr_body,
            verified_head_sha="e" * 40,
            verified_for_head_ref_oid=self.head_sha,
            verified_pr_body_sha256=_sha256(pr_body),
        )
        attestors = _collect_verified_attestors([item])
        self.assertEqual(attestors, [(4538, self.merge_sha, frozenset({self.target_a}))])

    def test_unverified_or_mismatched_pr_body_fails_closed(self) -> None:
        pr_body = f"Refs #1175\n\n{self.att_a}\n"
        good_digest = _sha256(pr_body)
        cases = [
            (
                "missing review_evidence",
                _make_verified_item(
                    4538, self.merge_sha, head_sha=self.head_sha,
                    commit_message=self.squashed_msg_without_marker, pr_body=pr_body,
                    include_review_evidence=False,
                ),
            ),
            (
                "missing verified_pr_body_sha256",
                _make_verified_item(
                    4538, self.merge_sha, head_sha=self.head_sha,
                    commit_message=self.squashed_msg_without_marker, pr_body=pr_body,
                    verified_pr_body_sha256=None,
                ),
            ),
            (
                "non-hex64 verified_pr_body_sha256",
                _make_verified_item(
                    4538, self.merge_sha, head_sha=self.head_sha,
                    commit_message=self.squashed_msg_without_marker, pr_body=pr_body,
                    verified_pr_body_sha256="not-a-digest",
                ),
            ),
            (
                "tampered pr_body digest mismatch",
                _make_verified_item(
                    4538, self.merge_sha, head_sha=self.head_sha,
                    commit_message=self.squashed_msg_without_marker, pr_body=pr_body + "\n<!-- tampered -->",
                    verified_pr_body_sha256=good_digest,
                ),
            ),
            (
                "verified_head_sha mismatch",
                _make_verified_item(
                    4538, self.merge_sha, head_sha=self.head_sha,
                    commit_message=self.squashed_msg_without_marker, pr_body=pr_body,
                    verified_head_sha="9" * 40,
                    verified_pr_body_sha256=good_digest,
                ),
            ),
            (
                "missing headRefOid",
                _make_verified_item(
                    4538, self.merge_sha, head_sha="",
                    commit_message=self.squashed_msg_without_marker, pr_body=pr_body,
                    verified_head_sha=self.head_sha,
                    verified_pr_body_sha256=good_digest,
                ),
            ),
            (
                "retroactive verified_via cannot attest",
                _make_verified_item(
                    4538, self.merge_sha, head_sha=self.head_sha,
                    commit_message=self.squashed_msg_without_marker, pr_body=pr_body,
                    review_evidence={
                        "verified_head_sha": self.head_sha,
                        "verified_pr_body_sha256": good_digest,
                        "verified_via": "retroactive_pr_attestation",
                    },
                ),
            ),
        ]
        for label, item in cases:
            with self.subTest(case=label):
                self.assertEqual(_extract_verified_attestor_pr_body(item, self.merge_sha), "")
                self.assertEqual(_collect_verified_attestors([item]), [])

    def test_malformed_verified_pr_body_marker_fails_closed(self) -> None:
        malformed_bodies = [
            "Refs #1175\n\n<!-- aimba-retroactive-attestation: {bad json} -->\n",
            'Refs #1175\n\n<!-- aimba-retroactive-attestation: {"version": 1, "attested_commits": []} -->\n',
            f'Refs #1175\n\n<!-- aimba-retroactive-attestation: {{"version": 1, "attested_commits": ["{self.target_a}"]}}',
            f'Refs #1175\n\naimba-retroactive-attestation: {{"version": 1, "attested_commits": ["{self.target_a}"]}}',
        ]
        for body in malformed_bodies:
            with self.subTest(body=body):
                item = _make_verified_item(
                    4538, self.merge_sha, head_sha=self.head_sha,
                    commit_message=self.squashed_msg_without_marker,
                    pr_body=body,
                    verified_pr_body_sha256=_sha256(body),
                )
                self.assertEqual(_collect_verified_attestors([item]), [])

    def test_malformed_commit_message_marker_fails_closed_even_with_valid_verified_pr_body(self) -> None:
        pr_body = f"Refs #1175\n\n{self.att_a}\n"
        bad_msg = "docs: attest (#4538)\n\n<!-- aimba-retroactive-attestation: {oops} -->\n"
        item = _make_verified_item(
            4538, self.merge_sha, head_sha=self.head_sha,
            commit_message=bad_msg,
            pr_body=pr_body,
            verified_pr_body_sha256=_sha256(pr_body),
        )
        self.assertEqual(_collect_verified_attestors([item]), [])

    def test_conflicting_commit_message_and_verified_pr_body_markers_fail_closed(self) -> None:
        # 1. Different target SHAs
        body_b = f"Refs #1175\n\n{self.att_b}\n"
        item_diff = _make_verified_item(
            4538, self.merge_sha, head_sha=self.head_sha,
            commit_message=f"docs: attest (#4538)\n\n{self.att_a}\n",
            pr_body=body_b,
            verified_pr_body_sha256=_sha256(body_b),
        )
        self.assertEqual(_collect_verified_attestors([item_diff]), [])

        # 2. Superset in verified PR body vs commit message
        body_ab = f"Refs #1175\n\n{make_attestation_block([self.target_a, self.target_b])}\n"
        item_superset = _make_verified_item(
            4538, self.merge_sha, head_sha=self.head_sha,
            commit_message=f"docs: attest (#4538)\n\n{self.att_a}\n",
            pr_body=body_ab,
            verified_pr_body_sha256=_sha256(body_ab),
        )
        self.assertEqual(_collect_verified_attestors([item_superset]), [])

        # 3. Valid commit message vs malformed verified PR body marker
        body_malformed = "Refs #1175\n\n<!-- aimba-retroactive-attestation: {oops} -->\n"
        item_malformed_body = _make_verified_item(
            4538, self.merge_sha, head_sha=self.head_sha,
            commit_message=f"docs: attest (#4538)\n\n{self.att_a}\n",
            pr_body=body_malformed,
            verified_pr_body_sha256=_sha256(body_malformed),
        )
        self.assertEqual(_collect_verified_attestors([item_malformed_body]), [])

    def test_matching_commit_message_and_verified_pr_body_succeed(self) -> None:
        body_a = f"Refs #1175\n\n{self.att_a}\n"
        item = _make_verified_item(
            4538, self.merge_sha, head_sha=self.head_sha,
            commit_message=f"docs: attest (#4538)\n\n{self.att_a}\n",
            pr_body=body_a,
            verified_pr_body_sha256=_sha256(body_a),
        )
        self.assertEqual(_collect_verified_attestors([item]), [(4538, self.merge_sha, frozenset({self.target_a}))])

    def test_unverified_post_merge_pr_body_edit_cannot_dos_valid_commit_message_attestation(self) -> None:
        item = _make_verified_item(
            4538, self.merge_sha, head_sha=self.head_sha,
            commit_message=f"docs: attest (#4538)\n\n{self.att_a}\n",
            pr_body=f"Tampered post-merge body\n\n{self.att_b}\n",
            verified_pr_body_sha256=None,
        )
        self.assertEqual(_collect_verified_attestors([item]), [(4538, self.merge_sha, frozenset({self.target_a}))])

    def test_code_fenced_marker_in_commit_message_still_allows_verified_pr_body_fallback(self) -> None:
        msg_code_only = (
            "docs: attest (#4538)\n\n"
            "Example in code fence:\n```html\n<!-- aimba-retroactive-attestation: {example} -->\n```\n"
            "Inline: `aimba-retroactive-attestation: foo`\n"
        )
        self.assertFalse(has_retroactive_attestation_marker(msg_code_only))
        body_a = f"Refs #1175\n\n{self.att_a}\n"
        self.assertEqual(_resolve_attestor_commits(msg_code_only, body_a), frozenset({self.target_a}))


class VerifiedPrBodyAttestationRealGitAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="art-attest-pr-body-fallback-")
        self.repo = init_git_repo(Path(self._tmp.name) / "repo", name="ART Test", email="art@example.invalid")
        commit_files(self.repo, {"base.txt": "base\n"}, "chore: base")
        run_git(self.repo, "checkout", "-b", BRANCH, check=True)
        self.c_target = commit_files(self.repo, {"domain.md": "v1\n"}, "docs(domain): add backlinks (#4427)")
        self.c_other = commit_files(self.repo, {"other.md": "o1\n"}, "feat: unrelated change (#4500)")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _pr_meta(
        self,
        number: int,
        merge_sha: str,
        *,
        head_sha: str,
        body: str = "",
        title: str = "pr",
    ) -> Dict[str, Any]:
        return {
            "number": number,
            "title": title,
            "state": "MERGED",
            "mergedAt": "2026-12-23T05:30:11Z",
            "baseRefName": BRANCH,
            "headRefOid": head_sha,
            "mergeCommit": {"oid": merge_sha},
            "body": body,
            "labels": [],
            "comments": [],
        }

    def test_in_batch_promotion_via_verified_pr_body_when_squash_dropped_marker(self) -> None:
        att_body = f"Refs #1175\n\n{make_attestation_block([self.c_target], reason='attest #4427')}\n"
        c_attest = commit_files(
            self.repo,
            {"attest.md": "attest\n"},
            "docs(attestation): retroactive attestation for #4427 (#4538)\n\n"
            "* docs(attestation): retroactive attestation for #4427\n"
            "* chore(ci): retrigger owner gate\n",
        )
        head_4538 = "4" * 40
        metas = {
            4427: self._pr_meta(4427, self.c_target, head_sha="2" * 40),
            4538: self._pr_meta(4538, c_attest, head_sha=head_4538, body=att_body),
        }

        def verify_evidence(meta: Dict[str, Any]) -> Any:
            if meta["number"] == 4427:
                return False, "historical evidence rejected"
            meta["_verified_review_marker"] = {
                "head_sha": head_4538,
                "verdict": "APPROVE_2X",
                "pr_body_sha256": _sha256(att_body),
            }
            return True, "ok"

        verified, unverified = audit_integrated_commits(
            [
                {"sha": self.c_target, "subject": "docs(domain): add backlinks (#4427)"},
                {"sha": c_attest, "subject": "docs(attestation): retroactive attestation for #4427 (#4538)"},
            ],
            lambda n: metas.get(n),
            verify_evidence,
            repo_dir=str(self.repo),
            integration_branch=BRANCH,
        )
        self.assertEqual(unverified, [])
        self.assertEqual([r["commit"]["sha"] for r in verified], [self.c_target, c_attest])
        self.assertEqual(verified[0]["attested_by_pr"], 4538)
        self.assertIn("retroactive_pr_attestation", verified[0]["verified_via"])

    def test_in_batch_unverified_pr_body_without_digest_fails_closed(self) -> None:
        att_body = f"Refs #1175\n\n{make_attestation_block([self.c_target], reason='attest #4427')}\n"
        c_attest = commit_files(
            self.repo,
            {"attest.md": "attest\n"},
            "docs(attestation): retroactive attestation for #4427 (#4538)\n\n* commit 1\n* commit 2\n",
        )
        head_4538 = "4" * 40
        metas = {
            4427: self._pr_meta(4427, self.c_target, head_sha="2" * 40),
            4538: self._pr_meta(4538, c_attest, head_sha=head_4538, body=att_body),
        }

        def verify_evidence(meta: Dict[str, Any]) -> Any:
            if meta["number"] == 4427:
                return False, "historical evidence rejected"
            # No pr_body_sha256 in verified marker -> PR body is NOT cryptographically bound.
            meta["_verified_review_marker"] = {"head_sha": head_4538, "verdict": "APPROVE_2X"}
            return True, "ok"

        verified, unverified = audit_integrated_commits(
            [
                {"sha": self.c_target, "subject": "docs(domain): add backlinks (#4427)"},
                {"sha": c_attest, "subject": "docs(attestation): retroactive attestation for #4427 (#4538)"},
            ],
            lambda n: metas.get(n),
            verify_evidence,
            repo_dir=str(self.repo),
            integration_branch=BRANCH,
        )
        self.assertEqual([r["commit"]["sha"] for r in verified], [c_attest])
        self.assertEqual([r["commit"]["sha"] for r in unverified], [self.c_target])

    def test_tail_commit_promotion_via_verified_pr_body_fallback(self) -> None:
        att_body = f"Refs #1175\n\n{make_attestation_block([self.c_target], reason='tail attest #4427')}\n"
        c_tail = commit_files(
            self.repo,
            {"tail_attest.md": "attest\n"},
            "docs(attestation): retroactive attestation for #4427 (#4538)\n\n"
            "* commit 1\n* commit 2\n",
        )
        head_4538 = "5" * 40
        metas = {
            4427: self._pr_meta(4427, self.c_target, head_sha="2" * 40),
            4538: self._pr_meta(4538, c_tail, head_sha=head_4538, body=att_body),
        }

        def verify_evidence(meta: Dict[str, Any]) -> Any:
            if meta["number"] == 4427:
                return False, "historical evidence rejected"
            meta["_verified_review_marker"] = {
                "head_sha": head_4538,
                "verdict": "APPROVE_2X",
                "pr_body_sha256": _sha256(att_body),
            }
            return True, "ok"

        verified, unverified = audit_integrated_commits(
            [{"sha": self.c_target, "subject": "docs(domain): add backlinks (#4427)"}],
            lambda n: metas.get(n),
            verify_evidence,
            repo_dir=str(self.repo),
            integration_branch=BRANCH,
            tail_commit_shas=[c_tail],
        )
        self.assertEqual(unverified, [])
        self.assertEqual([r["commit"]["sha"] for r in verified], [self.c_target])
        self.assertEqual(verified[0]["attested_by_pr"], 4538)

    def test_tail_commit_unverified_or_conflicting_pr_body_fails_closed(self) -> None:
        # Case 1: tail PR body has marker, but verified_pr_body_sha256 does NOT match -> fails closed.
        att_body = f"Refs #1175\n\n{make_attestation_block([self.c_target], reason='tail attest #4427')}\n"
        c_tail_unverified = commit_files(
            self.repo,
            {"tail_unv.md": "unv\n"},
            "docs(attestation): retroactive attestation for #4427 (#4538)\n\n* commit 1\n* commit 2\n",
        )
        head_4538 = "5" * 40
        metas = {
            4427: self._pr_meta(4427, self.c_target, head_sha="2" * 40),
            4538: self._pr_meta(4538, c_tail_unverified, head_sha=head_4538, body=att_body),
        }

        def verify_mismatched(meta: Dict[str, Any]) -> Any:
            if meta["number"] == 4427:
                return False, "historical evidence rejected"
            meta["_verified_review_marker"] = {
                "head_sha": head_4538,
                "verdict": "APPROVE_2X",
                "pr_body_sha256": "0" * 64,
            }
            return True, "ok"

        verified, unverified = audit_integrated_commits(
            [{"sha": self.c_target, "subject": "docs(domain): add backlinks (#4427)"}],
            lambda n: metas.get(n),
            verify_mismatched,
            repo_dir=str(self.repo),
            integration_branch=BRANCH,
            tail_commit_shas=[c_tail_unverified],
        )
        self.assertEqual(verified, [])
        self.assertEqual([r["commit"]["sha"] for r in unverified], [self.c_target])

        # Case 2: tail commit message attests c_target, but verified PR body attests c_other -> conflict fails closed.
        conflict_body = f"Refs #1175\n\n{make_attestation_block([self.c_other], reason='conflict')}\n"
        c_tail_conflict = commit_files(
            self.repo,
            {"tail_conflict.md": "conflict\n"},
            f"docs(attestation): conflict (#4539)\n\n{make_attestation_block([self.c_target])}\n",
        )
        head_4539 = "6" * 40
        metas[4539] = self._pr_meta(4539, c_tail_conflict, head_sha=head_4539, body=conflict_body)

        def verify_conflict(meta: Dict[str, Any]) -> Any:
            if meta["number"] == 4427:
                return False, "historical evidence rejected"
            meta["_verified_review_marker"] = {
                "head_sha": head_4539,
                "verdict": "APPROVE_2X",
                "pr_body_sha256": _sha256(conflict_body),
            }
            return True, "ok"

        verified2, unverified2 = audit_integrated_commits(
            [{"sha": self.c_target, "subject": "docs(domain): add backlinks (#4427)"}],
            lambda n: metas.get(n),
            verify_conflict,
            repo_dir=str(self.repo),
            integration_branch=BRANCH,
            tail_commit_shas=[c_tail_conflict],
        )
        self.assertEqual(verified2, [])
        self.assertEqual([r["commit"]["sha"] for r in unverified2], [self.c_target])

    def test_tail_commit_with_issue_suffix_falls_back_to_resolve_pr_number(self) -> None:
        att_body = f"Refs #1175\n\n{make_attestation_block([self.c_target], reason='attest via reverse lookup')}\n"
        c_tail = commit_files(
            self.repo,
            {"tail_rev.md": "rev\n"},
            "docs(attestation): retroactive attestation for #4427 (#1175)\n\n* commit 1\n* commit 2\n",
        )
        head_4538 = "7" * 40
        metas = {
            4427: self._pr_meta(4427, self.c_target, head_sha="2" * 40),
            4538: self._pr_meta(4538, c_tail, head_sha=head_4538, body=att_body),
        }

        def verify_evidence(meta: Dict[str, Any]) -> Any:
            if meta["number"] == 4427:
                return False, "historical evidence rejected"
            meta["_verified_review_marker"] = {
                "head_sha": head_4538,
                "verdict": "APPROVE_2X",
                "pr_body_sha256": _sha256(att_body),
            }
            return True, "ok"

        verified, unverified = audit_integrated_commits(
            [{"sha": self.c_target, "subject": "docs(domain): add backlinks (#4427)"}],
            lambda n: metas.get(n),
            verify_evidence,
            repo_dir=str(self.repo),
            integration_branch=BRANCH,
            resolve_pr_number=lambda sha: 4538 if sha.lower() == c_tail.lower() else None,
            tail_commit_shas=[c_tail],
        )
        self.assertEqual(unverified, [])
        self.assertEqual([r["commit"]["sha"] for r in verified], [self.c_target])
        self.assertEqual(verified[0]["attested_by_pr"], 4538)


class AutoMergeMultiCommitAttestationPreservationTests(unittest.TestCase):
    def test_auto_merge_passes_body_file_stdin_preserving_attestation_for_multicommit_pr(self) -> None:
        target_sha = "b726a8620aa45129b4e2f2024aa9410a99a868b0"
        head_sha = "b24ceb15d516ba5b9dca4b5d6cfcbb713fa877e2"
        att_block = make_attestation_block([target_sha], reason="attest #4427")
        pr_body = f"Refs #1175\n\n{att_block}\n"
        pr = {
            "number": 4538,
            "title": "docs(attestation): retroactive attestation for #4427",
            "body": pr_body,
            "state": "OPEN",
            "isDraft": False,
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "baseRefName": BRANCH,
            "baseRefOid": "f0ccb0ecb544361bc409709ee984d5c67df4e91c",
            "headRefOid": head_sha,
            "createdAt": "2026-12-23T04:00:00Z",
            "isCrossRepository": False,
            "labels": [{"name": "ready-for-release"}],
            "reviewDecision": "APPROVED",
            "commits": [{"oid": "0671270aedf3434cfa3e37687ceb30b6a202f90d"}, {"oid": head_sha}],
        }
        ev_payload = {
            "schema_version": 2,
            "head_sha": head_sha,
            "worker_session": "11111111-1111-4111-8111-111111111111",
            "reviewer_1": "22222222-2222-4222-8222-222222222222",
            "reviewer_2": "33333333-3333-4333-8333-333333333333",
            "verdict": "APPROVE_2X",
            "reviewer_1_prompt_sha256": "1" * 64,
            "reviewer_2_prompt_sha256": "2" * 64,
            "reviewer_1_reply": "Independent audit 1 passed with zero findings.\nFINAL_VERDICT: APPROVE",
            "reviewer_2_reply": "Independent audit 2 passed with zero findings.\nFINAL_VERDICT: APPROVE",
            "review_provider": "chatgpt",
            "pr_body_sha256": _sha256(pr_body),
        }
        receipt = f"{format_owner_gate_receipt(1, head_sha, 'passed')}\n### AIMBA Owner Gate"
        comments = [
            {"author": {"login": "oahcom0831-design"}, "createdAt": "2026-12-23T04:10:00Z", "body": f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(ev_payload)} -->"},
            {"author": {"login": "oahcom0831-design"}, "createdAt": "2026-12-23T04:15:00Z", "body": receipt},
        ]
        captured: List[tuple[tuple[str, ...], Optional[str]]] = []

        def _run_merge(cmd: Any, *, input_text: Optional[str] = None) -> subprocess.CompletedProcess[str]:
            captured.append((tuple(cmd), input_text))
            return subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr="")

        res = auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=frozenset({"oahcom0831-design"}),
            required_checks=("required-check",),
            env={},
            session_verifier=lambda _ev, _sha: (True, "ok"),
            get_pr_fn=lambda _r, _n: dict(pr),
            get_comments_fn=lambda _r, _n: list(comments),
            get_check_runs_fn=lambda _r, _sha: [{"name": "required-check", "status": "completed", "conclusion": "success", "app": {"id": 15368}}],
            run_merge_fn=_run_merge,
        )
        self.assertEqual(res.status, "merged")
        self.assertTrue(res.merged)
        self.assertEqual(len(captured), 1)
        cmd, stdin_body = captured[0]
        self.assertIn("--squash", cmd)
        self.assertIn("--body-file", cmd)
        self.assertEqual(cmd[cmd.index("--body-file") + 1], "-")
        self.assertEqual(stdin_body, pr_body)
        self.assertEqual(parse_retroactive_attestation_commits(stdin_body), frozenset({target_sha}))


if __name__ == "__main__":
    unittest.main()
