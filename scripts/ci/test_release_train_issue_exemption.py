#!/usr/bin/env python3
"""Regression tests for symmetric ``no-issue-required`` PR issue-binding exemption (P1-02)."""
from __future__ import annotations

import logging
import sys
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_issue_binding import (
    ISSUE_BINDING_EXEMPTION_LABEL,
    verify_pr_issue_binding,
)
from release_train_selection import CandidatePR, select_eligible_prs
from release_train_selection_replay import _verify_integrated_pr_evidence


class TestNoIssueRequiredExemption(unittest.TestCase):
    REPO = "oahcom/AiMemoryBrainArchitecture"

    def test_verify_pr_issue_binding_allows_explicit_no_issue_required_string_label(self) -> None:
        with self.assertLogs("release_train_issue_binding", level=logging.INFO) as cm:
            ok, reason = verify_pr_issue_binding(
                pr_number=4150,
                title="chore: release train housekeeping",
                body="No linked issue needed.",
                labels=["ready-for-release", ISSUE_BINDING_EXEMPTION_LABEL],
                repo_name=self.REPO,
                issue_verifier=None,
            )
        self.assertTrue(ok)
        self.assertEqual(reason, f"exempted_label:{ISSUE_BINDING_EXEMPTION_LABEL}")
        self.assertTrue(any("4150" in line and ISSUE_BINDING_EXEMPTION_LABEL in line for line in cm.output))

    def test_verify_pr_issue_binding_allows_github_dict_label_case_insensitively(self) -> None:
        ok, reason = verify_pr_issue_binding(
            pr_number=4150,
            title="chore: maintenance",
            body="",
            labels=[{"name": "ready-for-release"}, {"name": "NO-ISSUE-REQUIRED"}],
            repo_name=self.REPO,
            issue_verifier=None,
        )
        self.assertTrue(ok)
        self.assertEqual(reason, f"exempted_label:{ISSUE_BINDING_EXEMPTION_LABEL}")

    def test_verify_pr_issue_binding_without_exemption_label_still_fails_missing_linked_issue(self) -> None:
        for bad_labels in (
            None,
            [],
            ["ready-for-release"],
            [{"name": "ready-for-release"}],
            ["no-issue-required-extra"],
            "no-issue-required",
            {"name": "no-issue-required"},
        ):
            with self.subTest(labels=bad_labels):
                ok, reason = verify_pr_issue_binding(
                    pr_number=4151,
                    title="feat: missing issue link",
                    body="No issue ref here.",
                    labels=bad_labels,
                    repo_name=self.REPO,
                    issue_verifier=lambda _n: (True, "ok"),
                )
                self.assertFalse(ok)
                self.assertTrue(reason.startswith("missing_linked_issue:"), msg=reason)

    def test_select_eligible_prs_passes_pr_labels_for_exemption_and_blocks_non_exempt(self) -> None:
        exempt_pr = CandidatePR(
            number=4150,
            title="chore: exempt PR",
            head_sha="a" * 40,
            created_at="2026-12-13T10:00:00Z",
            is_draft=False,
            labels=["ready-for-release", "no-issue-required"],
            checks={"ci": "success"},
            comments=[],
            body="Housekeeping without issue",
            closing_issues=[],
        )
        non_exempt_pr = CandidatePR(
            number=4152,
            title="feat: missing issue",
            head_sha="b" * 40,
            created_at="2026-12-13T10:01:00Z",
            is_draft=False,
            labels=["ready-for-release"],
            checks={"ci": "success"},
            comments=[],
            body="Missing issue reference",
            closing_issues=[],
        )
        eligible, skipped = select_eligible_prs(
            [exempt_pr, non_exempt_pr],
            required=["ci"],
            require_review_evidence=False,
            require_ready_label=True,
            require_linked_issue=True,
            issue_verifier=lambda _n: (True, "ok"),
            repo_name=self.REPO,
        )
        self.assertEqual([pr.number for pr in eligible], [4150])
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0][0], 4152)
        self.assertTrue(skipped[0][1].startswith("missing_linked_issue:"), msg=skipped[0][1])

    def test_verify_integrated_pr_evidence_honors_no_issue_required_and_blocks_without_it(self) -> None:
        base_meta = {
            "number": 4150,
            "title": "chore: integrated exempt PR",
            "body": "No issue reference",
            "mergedAt": "2026-12-13T10:00:00Z",
            "headRefOid": "c" * 40,
            "comments": [],
            "closingIssuesReferences": [],
            "_integration_commit_sha": "d" * 40,
        }
        gh = mock.MagicMock()
        with mock.patch(
            "release_train_integration_evidence.verify_rebased_review_evidence",
            return_value=(True, "ok", "exact"),
        ):
            ok_exempt, reason_exempt = _verify_integrated_pr_evidence(
                {**base_meta, "labels": [{"name": "no-issue-required"}]},
                gh=gh,
                repo=self.REPO,
                tmpdir="/tmp",
                verify_review_evidence_fn=lambda *a, **k: (True, "ok"),
                integration_sess_verifier=None,
                issue_verifier=None,
            )
            ok_missing, reason_missing = _verify_integrated_pr_evidence(
                {**base_meta, "number": 4153, "labels": [{"name": "ready-for-release"}]},
                gh=gh,
                repo=self.REPO,
                tmpdir="/tmp",
                verify_review_evidence_fn=lambda *a, **k: (True, "ok"),
                integration_sess_verifier=None,
                issue_verifier=lambda _n: (True, "ok"),
            )
        self.assertTrue(ok_exempt, msg=reason_exempt)
        self.assertFalse(ok_missing)
        self.assertTrue(reason_missing.startswith("missing_linked_issue:"), msg=reason_missing)


if __name__ == "__main__":
    unittest.main()
