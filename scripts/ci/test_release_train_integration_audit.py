"""Audit and diagnostic integration regressions for release train."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import (
    audit_failure_label,
    audit_integrated_commits,
    diagnose_nonstandard_pr_bases,
    diagnose_superseded_integrations,
    extract_pr_numbers_from_commits,
)


class ReleaseTrainP0Issue2858Tests(unittest.TestCase):
    """Regression coverage for Issue #2858."""

    def test_real_release_2026_12_06_commit_subjects(self) -> None:
        subjects = [
            (
                "fix(release-train): avoid narrative verdict false-negatives "
                "(#2817) and unlock today branch on early abort (#2816) (#2838)"
            ),
            (
                "chore(release-train): post-PR#32 stability hardening "
                "and unified lock path (#2803) (#2839)"
            ),
            (
                "chore(governance): converge AID-2027-011, AID-2027-015, "
                "and AID-2026-001 manifests via NR-001 & L0 Human Proxy "
                "(#2837) (#2842)"
            ),
            (
                "test(bmcp-server): pin per-tool OutputSchema parity "
                "and drift negatives in RT-18 (#2836) (#2840)"
            ),
            (
                "fix(ci): sync release branch to main, fix canary timeout "
                "wrapper, and retry OUTCOME_UNKNOWN "
                "(#2811, AID-2026-1015) (#2815)"
            ),
            (
                "feat(rt-contract): converge all 20 RT gates "
                "(RT-01..RT-20) across 4 tracks (#2789)"
            ),
            (
                "fix(ci): converge PR #2734 governance and hygiene debt (#2747)"
            ),
        ]

        self.assertEqual(
            extract_pr_numbers_from_commits(subjects),
            [2838, 2839, 2842, 2840, 2815, 2789, 2747],
        )

    def test_missing_terminal_pr_reference_is_ignored(self) -> None:
        subjects = [
            "fix: no PR suffix",
            "fix: issue reference (#2817) and more text",
            "fix: PR-like reference (#12) trailing words",
            "",
        ]

        self.assertEqual(
            extract_pr_numbers_from_commits(subjects),
            [],
        )

    def test_terminal_pr_reference_allows_trailing_whitespace(self) -> None:
        self.assertEqual(
            extract_pr_numbers_from_commits([
                "fix: change (#41) ",
                "fix: change (#42)\t",
                "fix: change (#43)   ",
            ]),
            [41, 42, 43],
        )

    def test_terminal_pr_reference_allows_trailing_punctuation(self) -> None:
        self.assertEqual(
            extract_pr_numbers_from_commits([
                "fix: change (#51).",
                "fix: change (#52)!",
                "fix: change (#53), ",
                "fix: change (#54);",
            ]),
            [51, 52, 53, 54],
        )

    def test_noise_issue_reference_before_terminal_pr(self) -> None:
        self.assertEqual(
            extract_pr_numbers_from_commits([
                "fix(ci): retry OUTCOME_UNKNOWN "
                "(#2811, AID-2026-1015) (#2815)"
            ]),
            [2815],
        )

    def test_multiple_references_only_terminal_pr_is_extracted(self) -> None:
        self.assertEqual(
            extract_pr_numbers_from_commits([
                "fix one (#111) (#222)",
                "fix two (#333) and cherry-pick (#444)",
                "fix three (#555) (#666) (#777)",
            ]),
            [222, 444, 777],
        )

    def test_issue_references_do_not_trigger_pr_metadata_fetch(self) -> None:
        commit_sha = "a" * 40

        commit = {
            "sha": commit_sha,
            "subject": (
                "fix(release-train): avoid narrative verdict false-negatives "
                "(#2817) and unlock today branch on early abort "
                "(#2816) (#2838)"
            ),
        }

        fetched = []
        verified_metadata = []

        def fetch_pr_meta(number):
            fetched.append(number)
            return {
                "number": number,
                "state": "MERGED",
                "mergedAt": "2026-12-06T00:00:00Z",
                "baseRefName": "release/2026-12-06",
                "labels": [],
                "mergeCommit": {
                    "oid": commit_sha,
                },
            }

        def verify_evidence(meta):
            verified_metadata.append(meta)
            return True, "valid evidence"

        verified, unverified = audit_integrated_commits(
            [commit],
            fetch_pr_meta,
            verify_evidence,
            integration_branch="release/2026-12-06",
        )

        self.assertEqual(fetched, [2838])
        self.assertEqual(len(verified_metadata), 1)

        self.assertEqual(len(verified), 1)
        self.assertEqual(len(unverified), 0)

        self.assertEqual(verified[0]["pr_number"], 2838)
        self.assertEqual(verified[0]["commit"], commit)
        self.assertEqual(
            verified[0]["pr_meta"]["mergeCommit"]["oid"],
            commit_sha,
        )

    def test_missing_terminal_reference_remains_fail_closed(self) -> None:
        commit = {
            "sha": "b" * 40,
            "subject": "fix: issue reference (#2817) without PR suffix",
        }

        fetch = mock.Mock()
        verify = mock.Mock()

        verified, unverified = audit_integrated_commits(
            [commit],
            fetch,
            verify,
            integration_branch="release/2026-12-06",
        )

        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIsNone(unverified[0]["pr_number"])
        self.assertIn(
            "no (#PR) reference",
            unverified[0]["reason"],
        )

        fetch.assert_not_called()
        verify.assert_not_called()

    def test_issue_suffix_reverse_lookup_uses_unique_merged_pr_and_full_evidence(self) -> None:
        sha = "9" * 40
        commit = {"sha": sha, "subject": "fix: original squash subject (#2915)"}
        reverse = [{
            "number": 2949, "state": "closed", "merged_at": "2026-12-07T08:00:00Z",
            "merge_commit_sha": sha, "base": {"ref": "release/2026-12-07"},
        }]
        meta = {
            "number": 2949, "state": "MERGED",
            "mergedAt": "2026-12-07T08:00:00Z",
            "baseRefName": "release/2026-12-07",
            "headRefOid": "8" * 40, "mergeCommit": {"oid": sha}, "labels": [],
        }
        evidence_calls = []
        verified, rejected = audit_integrated_commits(
            [commit], lambda number: None if number == 2915 else meta,
            lambda value: evidence_calls.append(value) or (True, "all evidence valid"),
            fetch_prs_for_commit=lambda value: reverse,
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(rejected, [])
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["pr_number"], 2949)
        self.assertEqual(len(evidence_calls), 1)
        self.assertEqual(evidence_calls[0]["_integration_commit_sha"], sha)

    def test_reverse_lookup_zero_matches_fails_closed(self) -> None:
        sha = "a" * 40
        verified, rejected = audit_integrated_commits(
            [{"sha": sha, "subject": "issue (#2915)"}], lambda _n: None,
            lambda _meta: (True, "valid evidence"), fetch_prs_for_commit=lambda _sha: [],
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(verified, [])
        self.assertIn("strict matches=0", rejected[0]["reason"])

    def test_reverse_lookup_multiple_matches_fails_closed(self) -> None:
        sha = "b" * 40
        candidate = {
            "state": "closed", "merged_at": "2026-12-07T08:00:00Z",
            "merge_commit_sha": sha, "base": {"ref": "release/2026-12-07"},
        }
        verified, rejected = audit_integrated_commits(
            [{"sha": sha, "subject": "issue (#2915)"}], lambda _n: None,
            lambda _meta: (True, "valid evidence"),
            fetch_prs_for_commit=lambda _sha: [dict(candidate, number=2949), dict(candidate, number=2950)],
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(verified, [])
        self.assertIn("strict matches=2", rejected[0]["reason"])

    def test_reverse_lookup_rejects_merge_sha_base_or_merged_at_mismatch(self) -> None:
        sha = "c" * 40
        valid = {
            "number": 2949, "state": "closed", "merged_at": "2026-12-07T08:00:00Z",
            "merge_commit_sha": sha, "base": {"ref": "release/2026-12-07"},
        }
        invalid_candidates = [
            dict(valid, merge_commit_sha="d" * 40),
            dict(valid, base={"ref": "main"}),
            dict(valid, merged_at=None),
        ]
        for candidate in invalid_candidates:
            with self.subTest(candidate=candidate):
                verified, rejected = audit_integrated_commits(
                    [{"sha": sha, "subject": "issue (#2915)"}], lambda _n: None,
                    lambda _meta: (True, "valid evidence"), fetch_prs_for_commit=lambda _sha: [candidate],
                    integration_branch="release/2026-12-07",
                )
                self.assertEqual(verified, [])
                self.assertIn("strict matches=0", rejected[0]["reason"])

    def test_reverse_lookup_unique_pr_still_requires_valid_evidence(self) -> None:
        sha = "e" * 40
        candidate = {
            "number": 2949, "state": "closed", "merged_at": "2026-12-07T08:00:00Z",
            "merge_commit_sha": sha, "base": {"ref": "release/2026-12-07"},
        }
        meta = {
            "number": 2949, "state": "MERGED",
            "mergedAt": "2026-12-07T08:00:00Z",
            "baseRefName": "release/2026-12-07",
            "headRefOid": "f" * 40, "mergeCommit": {"oid": sha}, "labels": [],
        }
        for evidence_result in (False, (False, "11-field evidence invalid")):
            with self.subTest(evidence_result=evidence_result):
                verified, rejected = audit_integrated_commits(
                    [{"sha": sha, "subject": "issue (#2915)"}], lambda _n: meta,
                    lambda _meta: evidence_result,
                    fetch_prs_for_commit=lambda _sha: [candidate],
                    integration_branch="release/2026-12-07",
                )
                self.assertEqual(verified, [])
                self.assertEqual(len(rejected), 1)
                self.assertIn("evidence", rejected[0]["reason"])

    def test_wrong_merge_commit_sha_remains_fail_closed(self) -> None:
        commit = {
            "sha": "c" * 40,
            "subject": "fix: change (#101)",
        }

        verified, unverified = audit_integrated_commits(
            [commit],
            lambda number: {
                "number": number,
                "state": "MERGED",
                "mergedAt": "2026-12-06T00:00:00Z",
                "baseRefName": "release/2026-12-06",
                "labels": [],
                "mergeCommit": {
                    "oid": "d" * 40,
                },
            },
            lambda _meta: (True, "valid evidence"),
            integration_branch="release/2026-12-06",
        )

        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn(
            "does not match",
            unverified[0]["reason"],
        )

    def test_superseded_integration_detects_overlapping_normalized_file_paths(self) -> None:
        report = diagnose_superseded_integrations(
            [{
                "number": 3101,
                "issue_numbers": [],
                "changed_files": ["./scripts\\ci\\release_train.py", "scripts/ci/release_train.py"],
            }],
            [{
                "sha": "a" * 40,
                "pr_number": 3102,
                "issue_numbers": [],
                "changed_files": ["scripts/ci/release_train.py", "scripts/ci/release_train_integration.py"],
            }],
        )
        self.assertEqual(report["status"], "complete")
        self.assertEqual(len(report["matches"]), 1)
        self.assertEqual(report["matches"][0]["issue_numbers"], [])
        self.assertEqual(report["matches"][0]["overlapping_files"], ["scripts/ci/release_train.py"])
        self.assertEqual(report["matches"][0]["integrated_commits"][0]["pr_number"], 3102)

    def test_superseded_integration_remains_backward_compatible_without_changed_files(self) -> None:
        report = diagnose_superseded_integrations(
            [{"number": 3201, "issue_numbers": [42]}],
            [{"sha": "b" * 40, "pr_number": 3202, "issue_numbers": [42]}],
        )
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["matches"][0]["overlapping_files"], [])

    def test_superseded_integration_positive_and_negative(self) -> None:
        open_prs = [
            {
                "number": 2818,
                "issue_numbers": [2817, 2816],
            },
            {
                "number": 2785,
                "issue_numbers": [2803],
            },
            {
                "number": 3000,
                "issue_numbers": [9999],
            },
        ]

        integrated_commits = [
            {
                "sha": "a" * 40,
                "pr_number": 2838,
                "issue_numbers": [2817, 2816],
            },
            {
                "sha": "b" * 40,
                "pr_number": 2839,
                "issue_numbers": [2803],
            },
        ]

        report = diagnose_superseded_integrations(
            open_prs,
            integrated_commits,
        )

        self.assertEqual(report["status"], "complete")
        self.assertEqual(len(report["matches"]), 2)

        self.assertEqual(
            report["matches"][0]["status"],
            "superseded-by-integration",
        )
        self.assertEqual(
            report["matches"][0]["pr_number"],
            2818,
        )
        self.assertEqual(
            report["matches"][0]["issue_numbers"],
            [2816, 2817],
        )
        self.assertEqual(
            report["matches"][0]["integrated_commits"][0]["pr_number"],
            2838,
        )

        self.assertEqual(
            report["matches"][1]["pr_number"],
            2785,
        )
        self.assertEqual(
            report["matches"][1]["integrated_commits"][0]["pr_number"],
            2839,
        )

        self.assertEqual(report["invalid_open_prs"], [])
        self.assertEqual(report["invalid_integrated_commits"], [])

        # Report is directly JSON serializable.
        self.assertIsInstance(json.dumps(report), str)

    def test_superseded_integration_does_not_match_unrelated_issue(self) -> None:
        report = diagnose_superseded_integrations(
            [
                {
                    "number": 3001,
                    "issue_numbers": [9001],
                }
            ],
            [
                {
                    "sha": "e" * 40,
                    "pr_number": 3002,
                    "issue_numbers": [9002],
                }
            ],
        )

        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["matches"], [])

    def test_superseded_integration_rejects_malformed_inputs(self) -> None:
        report = diagnose_superseded_integrations(
            [
                {
                    "number": True,
                    "issue_numbers": [2817],
                },
                {
                    "number": 2818,
                },
            ],
            [
                {
                    "sha": "",
                    "pr_number": 2838,
                    "issue_numbers": [2817],
                },
                {
                    "sha": "f" * 40,
                    "pr_number": 2839,
                    "issue_numbers": [True],
                },
            ],
        )

        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(len(report["invalid_open_prs"]), 2)
        self.assertEqual(
            len(report["invalid_integrated_commits"]),
            2,
        )
        self.assertIsInstance(json.dumps(report), str)

    def test_superseded_integration_rejects_non_sequence(self) -> None:
        report = diagnose_superseded_integrations(
            "not-a-sequence",
            [],
        )

        self.assertEqual(report["status"], "incomplete")
        self.assertTrue(report["invalid_open_prs"])

    def test_nonstandard_base_positive_and_negative(self) -> None:
        report = diagnose_nonstandard_pr_bases(
            [
                {
                    "number": 2844,
                    "baseRefName": (
                        "fix/2817-2816-release-train-verdict-and-cleanup"
                    ),
                },
                {
                    "number": 2850,
                    "baseRefName": "main",
                },
                {
                    "number": 2851,
                    "baseRefName": "release/2026-12-06",
                },
            ],
            "release/2026-12-06",
        )

        self.assertEqual(report["status"], "complete")
        self.assertEqual(len(report["diagnostics"]), 1)

        diagnostic = report["diagnostics"][0]

        self.assertEqual(
            diagnostic["status"],
            "nonstandard-base",
        )
        self.assertEqual(diagnostic["pr_number"], 2844)
        self.assertEqual(
            diagnostic["baseRefName"],
            "fix/2817-2816-release-train-verdict-and-cleanup",
        )

        self.assertEqual(report["invalid_open_prs"], [])
        self.assertIsInstance(json.dumps(report), str)

    def test_nonstandard_base_rejects_malformed_inputs(self) -> None:
        report = diagnose_nonstandard_pr_bases(
            [
                {
                    "number": 2844,
                    "baseRefName": "",
                },
                {
                    "number": True,
                    "baseRefName": "main",
                },
                {
                    "number": 2845,
                },
            ],
            "release/2026-12-06",
        )

        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(len(report["invalid_open_prs"]), 3)

    def test_nonstandard_base_rejects_invalid_today_branch(self) -> None:
        report = diagnose_nonstandard_pr_bases(
            [],
            "release/not-a-date",
        )

        self.assertEqual(report["status"], "incomplete")
        self.assertTrue(report["invalid_open_prs"])

    def test_nonstandard_base_rejects_non_sequence(self) -> None:
        report = diagnose_nonstandard_pr_bases(
            None,
            "release/2026-12-06",
        )

        self.assertEqual(report["status"], "incomplete")
        self.assertTrue(report["invalid_open_prs"])


class ReleaseTrainDiagnosticIntegrationTests(unittest.TestCase):
    def test_release_train_emits_both_production_diagnostics(self) -> None:
        from contextlib import redirect_stderr
        from unittest import mock

        gh = mock.Mock()
        gh.list_open_prs_for_diagnostics.return_value = [
            {"number": 2901, "baseRefName": "feature/stacked", "closingIssuesReferences": [{"number": 2858}], "files": [{"path": "scripts/ci/release_train.py"}]},
        ]
        verified = [{
            "pr_number": 2890,
            "commit": {"sha": "a" * 40},
            "pr_meta": {"closingIssuesReferences": [{"number": 2858}], "files": [{"path": "scripts/ci/release_train.py"}]},
        }]
        with (
            mock.patch.object(rt, "diagnose_superseded_integrations", wraps=diagnose_superseded_integrations) as superseded,
            mock.patch.object(rt, "diagnose_nonstandard_pr_bases", wraps=diagnose_nonstandard_pr_bases) as nonstandard,
            redirect_stderr(io.StringIO()) as log,
        ):
            reports = rt._emit_integration_diagnostics(gh, verified, "release/2026-12-06")

        superseded.assert_called_once()
        nonstandard.assert_called_once()
        self.assertEqual(reports["superseded_integrations"]["matches"][0]["pr_number"], 2901)
        self.assertEqual(
            reports["superseded_integrations"]["matches"][0]["overlapping_files"],
            ["scripts/ci/release_train.py"],
        )
        self.assertEqual(reports["nonstandard_pr_bases"]["diagnostics"][0]["pr_number"], 2901)
        self.assertIn('"diagnostic": "superseded_integrations"', log.getvalue())
        self.assertIn('"diagnostic": "nonstandard_pr_bases"', log.getvalue())

    def test_release_train_diagnostics_are_explicitly_incomplete_without_open_pr_context(self) -> None:
        from contextlib import redirect_stderr
        gh = mock.Mock()
        gh.list_open_prs_for_diagnostics.side_effect = RuntimeError("metadata unavailable")
        with redirect_stderr(io.StringIO()):
            reports = rt._emit_integration_diagnostics(gh, [], "release/2026-12-06")
        self.assertEqual(reports["superseded_integrations"]["status"], "incomplete")
        self.assertEqual(reports["nonstandard_pr_bases"]["status"], "incomplete")
        self.assertIn("metadata unavailable", reports["nonstandard_pr_bases"]["open_prs_error"])


class IntegrationProvenanceContractTests(unittest.TestCase):
    """Issue #2961: the suffix path and the reverse path share one contract.

    Round-1 review (acct11) reproduced a P1 bypass: a squash commit carrying a
    terminal ``(#N)`` suffix whose PR was merged into ``main`` passed the audit
    because the normal path never checked ``state``/``mergedAt`` or
    ``baseRefName``. The suffix-path cases and the metadata-contradiction case
    fail on that implementation; the remaining cases are positive controls or
    guards for behaviour that already held.
    """

    branch = "release/2026-12-06"

    @staticmethod
    def _meta(number, sha, *, state="MERGED", merged_at="2026-12-06T00:00:00Z",
              base="release/2026-12-06"):
        return {
            "number": number,
            "state": state,
            "mergedAt": merged_at,
            "baseRefName": base,
            "mergeCommit": {"oid": sha},
            "labels": [],
        }

    @staticmethod
    def _rest(number, sha, *, state="closed", merged_at="2026-12-06T00:00:00Z",
              base="release/2026-12-06"):
        return {
            "number": number,
            "state": state,
            "merged_at": merged_at,
            "merge_commit_sha": sha,
            "base": {"ref": base},
        }

    def _audit(self, commit, meta, **kwargs):
        evidence = mock.Mock(return_value=(True, "valid evidence"))
        return audit_integrated_commits(
            [commit], lambda _number: meta, evidence,
            integration_branch=kwargs.pop("integration_branch", self.branch),
            **kwargs,
        ), evidence

    def test_suffix_path_rejects_pr_merged_into_main(self) -> None:
        sha = "1" * 40
        commit = {"sha": sha, "subject": "fix: landed on main (#2901)"}

        (verified, rejected), evidence = self._audit(
            commit, self._meta(2901, sha, base="main"),
        )

        self.assertEqual(verified, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("not the audited integration branch", rejected[0]["reason"])
        self.assertIn("'main'", rejected[0]["reason"])
        evidence.assert_not_called()

    def test_missing_or_malformed_labels_fail_closed_with_auditable_reason(self) -> None:
        sha = "9" * 40
        commit = {"sha": sha, "subject": "fix: metadata boundary (#2909)"}
        cases = ("missing", None, {"edges": []}, [None])

        for labels in cases:
            with self.subTest(labels=labels):
                meta = self._meta(2909, sha)
                if labels == "missing":
                    meta.pop("labels")
                else:
                    meta["labels"] = labels
                (verified, rejected), evidence = self._audit(commit, meta)
                self.assertEqual(verified, [])
                self.assertEqual(len(rejected), 1)
                self.assertIn("PR labels metadata is missing or malformed", rejected[0]["reason"])
                self.assertEqual(rejected[0]["metadata_validation_error"], rejected[0]["reason"])
                evidence.assert_not_called()

    def test_malformed_owner_reject_comment_container_is_auditable(self) -> None:
        sha = "a" * 40
        commit = {"sha": sha, "subject": "fix: malformed comments (#2910)"}
        meta = self._meta(2910, sha)
        meta["comments"] = {"edges": []}

        (verified, rejected), evidence = self._audit(commit, meta)
        self.assertEqual(verified, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("PR comments metadata is malformed", rejected[0]["reason"])
        self.assertEqual(rejected[0]["metadata_validation_error"], rejected[0]["reason"])
        evidence.assert_not_called()

    def test_suffix_path_rejects_open_and_closed_unmerged_prs(self) -> None:
        sha = "2" * 40
        commit = {"sha": sha, "subject": "fix: pending (#2902)"}
        cases = [
            self._meta(2902, sha, state="OPEN", merged_at=None),
            self._meta(2902, sha, state="closed", merged_at=None),
            self._meta(2902, sha, state=None, merged_at=None),
        ]

        for meta in cases:
            with self.subTest(state=meta["state"], merged_at=meta["mergedAt"]):
                (verified, rejected), evidence = self._audit(commit, meta)
                self.assertEqual(verified, [])
                self.assertEqual(len(rejected), 1)
                self.assertIn("merge", rejected[0]["reason"])
                evidence.assert_not_called()

    def test_reverse_lookup_cannot_launder_a_main_bound_pr(self) -> None:
        sha = "3" * 40
        commit = {"sha": sha, "subject": "issue reference (#2961)"}
        candidates = [self._rest(2961, sha, base="main")]

        (verified, rejected), evidence = self._audit(
            commit, None, fetch_prs_for_commit=lambda _sha: candidates,
        )

        self.assertEqual(verified, [])
        self.assertIn("strict matches=0", rejected[0]["reason"])
        evidence.assert_not_called()

    def test_reverse_lookup_rejects_meta_that_contradicts_its_rest_association(self) -> None:
        sha = "4" * 40
        commit = {"sha": sha, "subject": "issue reference (#2961)"}
        candidates = [self._rest(2961, sha)]
        dishonest_meta = self._meta(2961, sha, base="main")

        (verified, rejected), evidence = self._audit(
            commit, dishonest_meta, fetch_prs_for_commit=lambda _sha: candidates,
        )

        self.assertEqual(verified, [])
        self.assertIn("reverse-resolved PR metadata rejected", rejected[0]["reason"])
        self.assertIn("not the audited integration branch", rejected[0]["reason"])
        evidence.assert_not_called()

    def test_suffix_path_accepts_only_full_provenance(self) -> None:
        sha = "5" * 40
        commit = {"sha": sha, "subject": "fix: integrated (#2905)"}

        (verified, rejected), evidence = self._audit(
            commit, self._meta(2905, sha),
        )

        self.assertEqual(rejected, [])
        self.assertEqual([item["pr_number"] for item in verified], [2905])
        evidence.assert_called_once()

    def test_reverse_lookup_accepts_a_single_strict_association(self) -> None:
        sha = "6" * 40
        commit = {"sha": sha, "subject": "issue reference without PR suffix"}
        candidates = [self._rest(2961, sha), self._rest(2962, "7" * 40, base="main")]

        verified, rejected = audit_integrated_commits(
            [commit], lambda number: self._meta(number, sha),
            lambda _meta: (True, "valid evidence"),
            fetch_prs_for_commit=lambda _sha: candidates,
            integration_branch=self.branch,
        )

        self.assertEqual(rejected, [])
        self.assertEqual([item["pr_number"] for item in verified], [2961])

    def test_reverse_lookup_rejects_metadata_for_a_different_pr(self) -> None:
        sha = "9" * 40
        commit = {"sha": sha, "subject": "issue reference without PR suffix"}

        verified, rejected = audit_integrated_commits(
            [commit], lambda _number: self._meta(9999, sha),
            lambda _meta: (True, "valid evidence"),
            fetch_prs_for_commit=lambda _sha: [self._rest(2961, sha)],
            integration_branch=self.branch,
        )

        self.assertEqual(verified, [])
        self.assertIn(
            "does not carry the associated PR number", rejected[0]["reason"],
        )

    def test_failure_label_carries_commit_and_pr_context(self) -> None:
        self.assertEqual(
            audit_failure_label({
                "commit": {"sha": "a" * 40}, "pr_number": None, "reason": "boom",
            }),
            "aaaaaaaaa (-): boom",
        )
        self.assertEqual(
            audit_failure_label({
                "commit": {"sha": "b" * 40}, "pr_number": 2961, "reason": "boom",
            }),
            "bbbbbbbbb #2961: boom",
        )

    def test_failed_reverse_lookup_keeps_the_suffix_violation(self) -> None:
        sha = "d" * 40
        commit = {"sha": sha, "subject": "fix: landed on main (#2901)"}

        verified, rejected = audit_integrated_commits(
            [commit], lambda _number: self._meta(2901, sha, base="main"),
            lambda _meta: (True, "valid evidence"),
            fetch_prs_for_commit=lambda _sha: [self._rest(2901, sha, base="main")],
            integration_branch=self.branch,
        )

        self.assertEqual(verified, [])
        reason = rejected[0]["reason"]
        self.assertIn("not the audited integration branch", reason)
        self.assertIn("reverse lookup", reason)
        self.assertNotIn("no (#PR) reference", reason)

    def test_evidence_must_return_a_decision_tuple(self) -> None:
        sha = "a" * 40
        commit = {"sha": sha, "subject": "fix: integrated (#2911)"}

        for outcome in (True, "review evidence missing", {"ok": True}):
            with self.subTest(outcome=outcome):
                verified, rejected = audit_integrated_commits(
                    [commit], lambda _number: self._meta(2911, sha),
                    lambda _meta, _outcome=outcome: _outcome,
                    integration_branch=self.branch,
                )
                self.assertEqual(verified, [])
                self.assertIn("no decision tuple", rejected[0]["reason"])

    def test_suffix_path_rejects_metadata_for_a_different_pr(self) -> None:
        sha = "b" * 40
        commit = {"sha": sha, "subject": "fix: integrated (#2912)"}

        verified, rejected = audit_integrated_commits(
            [commit], lambda _number: self._meta(9999, sha),
            lambda _meta: (True, "valid evidence"),
            integration_branch=self.branch,
        )

        self.assertEqual(verified, [])
        self.assertIn("does not match requested #2912", rejected[0]["reason"])

    def test_issue_number_without_suffix_resolves_by_reverse_lookup(self) -> None:
        sha = "c" * 40
        commit = {"sha": sha, "subject": "fix: closes issue 2961 without PR suffix"}
        candidates = [self._rest(2913, sha)]

        verified, rejected = audit_integrated_commits(
            [commit], lambda number: self._meta(number, sha),
            lambda _meta: (True, "valid evidence"),
            fetch_prs_for_commit=lambda _sha: candidates,
            integration_branch=self.branch,
        )

        self.assertEqual(rejected, [])
        self.assertEqual([item["pr_number"] for item in verified], [2913])

    def test_missing_integration_branch_is_a_contract_error(self) -> None:
        with self.assertRaises(TypeError):
            audit_integrated_commits(
                [{"sha": "8" * 40, "subject": "fix (#2908)"}],
                lambda _number: self._meta(2908, "8" * 40),
                lambda _meta: (True, "valid evidence"),
            )


class BlockedAttestorAccountingTests(unittest.TestCase):
    """P0-1: blocked attestors must be explained in the ledger, never silently dropped or promoted."""

    BRANCH = "release/2026-12-17"

    def _meta(self, number: int, sha: str, *, labels=(), comments=()) -> dict:
        return {
            "number": number,
            "title": f"feat: pr {number}",
            "headRefOid": sha,
            "state": "MERGED",
            "mergedAt": "2026-12-17T00:00:00Z",
            "baseRefName": self.BRANCH,
            "mergeCommit": {"oid": sha},
            "labels": [{"name": name} for name in labels],
            "comments": [{"body": body} for body in comments],
        }

    def test_blocked_attestors_are_returned_as_unverified_with_machine_readable_reasons(self) -> None:
        commits = [
            {"sha": "1" * 40, "subject": "feat: ejected (#601)"},
            {"sha": "2" * 40, "subject": "feat: triage (#602)"},
            {"sha": "3" * 40, "subject": "feat: owner reject (#603)"},
            {"sha": "4" * 40, "subject": "feat: both labels (#604)"},
            {"sha": "5" * 40, "subject": "feat: clean (#605)"},
        ]
        metas = {
            601: self._meta(601, "1" * 40, labels=("release-ejected",)),
            602: self._meta(602, "2" * 40, labels=("needs-owner-triage",)),
            603: self._meta(603, "3" * 40, comments=("<!-- aimba-owner-reject-isolation: pr=#603 -->",)),
            604: self._meta(604, "4" * 40, labels=("release-ejected", "needs-owner-triage")),
            605: self._meta(605, "5" * 40),
        }
        verified, unverified = audit_integrated_commits(
            commits,
            lambda number: metas.get(number),
            lambda _meta: (True, "valid evidence"),
            integration_branch=self.BRANCH,
        )
        self.assertEqual([record["commit"]["sha"] for record in verified], ["5" * 40])
        self.assertEqual(
            [record["commit"]["sha"] for record in unverified],
            ["1" * 40, "2" * 40, "3" * 40, "4" * 40],
        )
        self.assertEqual(
            [record["reason"] for record in unverified],
            [
                "blocked_attestor:release-ejected",
                "blocked_attestor:needs-owner-triage",
                "blocked_attestor:owner-reject-isolation",
                "blocked_attestor:needs-owner-triage,release-ejected",
            ],
        )
        self.assertTrue(all(record.get("blocked_attestor") is True for record in unverified))
        # Every audited commit is accounted for exactly once (no silent disappearance).
        self.assertEqual(len(verified) + len(unverified), len(commits))
        ledger_shas = {
            record["commit"]["sha"] for record in [*verified, *unverified]
        }
        self.assertEqual(ledger_shas, {commit["sha"] for commit in commits})

    def test_confirmed_no_merged_pr_candidates_rejects_every_merged_pr_shape(self) -> None:
        from scripts.ci._release_train_integration_helpers import _is_confirmed_no_merged_pr_candidates

        sha = "a" * 40
        merged_shapes = [
            # (a) merged PR with a missing merge SHA
            {"number": 1, "merged_at": "2026-12-17T00:00:00Z", "merge_commit_sha": None},
            # (b) rebase merge: the PR's merge SHA is not the commit under audit
            {"number": 1, "merged_at": "2026-12-17T00:00:00Z", "merge_commit_sha": "b" * 40},
            # (c) merged flag with a non-string merged_at
            {"number": 1, "merged": True, "merged_at": None},
        ]
        for candidate in merged_shapes:
            with self.subTest(candidate=candidate):
                self.assertFalse(_is_confirmed_no_merged_pr_candidates([candidate], sha))
        self.assertTrue(_is_confirmed_no_merged_pr_candidates(
            [{"number": 1, "merged": False, "merged_at": None, "merge_commit_sha": None}], sha,
        ))
        # A valid empty list is GitHub's authoritative "no PR associated" answer (documented contract).
        self.assertTrue(_is_confirmed_no_merged_pr_candidates([], sha))


if __name__ == "__main__":
    unittest.main()
