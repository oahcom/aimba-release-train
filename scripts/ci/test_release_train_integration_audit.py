"""Audit and diagnostic integration regressions for release train."""
from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import (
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
                "mergeCommit": {
                    "oid": commit_sha,
                },
            }

        def verify_evidence(meta):
            verified_metadata.append(meta)
            return True

        verified, unverified = audit_integrated_commits(
            [commit],
            fetch_pr_meta,
            verify_evidence,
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

    def test_wrong_merge_commit_sha_remains_fail_closed(self) -> None:
        commit = {
            "sha": "c" * 40,
            "subject": "fix: change (#101)",
        }

        verified, unverified = audit_integrated_commits(
            [commit],
            lambda number: {
                "number": number,
                "mergeCommit": {
                    "oid": "d" * 40,
                },
            },
            lambda _meta: True,
        )

        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn(
            "does not match",
            unverified[0]["reason"],
        )

    def test_superseded_integration_overlap_only_is_fail_closed_not_superseded(self) -> None:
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
        self.assertEqual(report["matches"], [])
        self.assertEqual(len(report["overlap_candidates"]), 1)
        cand = report["overlap_candidates"][0]
        self.assertEqual(cand["status"], "overlap-not-superseded")
        self.assertEqual(cand["issue_numbers"], [])
        self.assertEqual(cand["overlapping_files"], ["scripts/ci/release_train.py"])
        self.assertEqual(cand["integrated_commits"][0]["pr_number"], 3102)
        self.assertIn("fail-closed", cand["verification_reason"])

    def test_superseded_integration_remains_backward_compatible_without_changed_files(self) -> None:
        report = diagnose_superseded_integrations(
            [{"number": 3201, "issue_numbers": [42]}],
            [{"sha": "b" * 40, "pr_number": 3202, "issue_numbers": [42]}],
        )
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["matches"], [])
        self.assertEqual(report["overlap_candidates"][0]["overlapping_files"], [])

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
            verify_superseded=lambda pr, _ints: (
                (True, "zero_net_diff_merge_tree", "verified")
                if pr["number"] == 2818
                else (False, "", "net diff is not subsumed in target branch")
            ),
        )

        self.assertEqual(report["status"], "complete")
        self.assertEqual(len(report["matches"]), 1)
        self.assertEqual(len(report["overlap_candidates"]), 1)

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
            report["matches"][0]["verified_via"],
            "zero_net_diff_merge_tree",
        )

        self.assertEqual(
            report["overlap_candidates"][0]["pr_number"],
            2785,
        )
        self.assertEqual(
            report["overlap_candidates"][0]["integrated_commits"][0]["pr_number"],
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
        self.assertEqual(reports["superseded_integrations"]["matches"], [])
        self.assertEqual(
            reports["superseded_integrations"]["overlap_candidates"][0]["pr_number"],
            2901,
        )
        self.assertEqual(
            reports["superseded_integrations"]["overlap_candidates"][0]["overlapping_files"],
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


class RealGitSupersededVerificationTests(unittest.TestCase):
    """End-to-end real-git regression tests for fail-closed superseded verification."""

    def _init_repo(self, td: str) -> str:
        import subprocess
        def g(*args: str) -> str:
            proc = subprocess.run(
                ["git", *args], cwd=td, capture_output=True, text=True, check=True
            )
            return proc.stdout.strip()
        g("init", "-b", "main")
        g("config", "user.name", "Test")
        g("config", "user.email", "test@example.com")
        with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
            fh.write("line1\nline2\nline3\nline4\nline5\n")
        g("add", "INDEX.md")
        g("commit", "-m", "init")
        return g("rev-parse", "HEAD")

    def test_real_git_different_edit_to_same_file_is_not_superseded(self) -> None:
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as td:
            base = self._init_repo(td)
            # Integrated commit edits line1
            subprocess.run(["git", "checkout", "-b", "release/2026-12-08"], cwd=td, check=True, capture_output=True)
            with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
                fh.write("LINE1_INTEGRATED\nline2\nline3\nline4\nline5\n")
            subprocess.run(["git", "commit", "-am", "integrated (#100)"], cwd=td, check=True, capture_output=True)
            int_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, capture_output=True, text=True, check=True).stdout.strip()

            # Open PR edits line5 of the same file
            subprocess.run(["git", "checkout", "-b", "pr/101", base], cwd=td, check=True, capture_output=True)
            with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
                fh.write("line1\nline2\nline3\nline4\nLINE5_OPEN_PR\n")
            subprocess.run(["git", "commit", "-am", "open pr (#101)"], cwd=td, check=True, capture_output=True)
            pr_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, capture_output=True, text=True, check=True).stdout.strip()

            report = diagnose_superseded_integrations(
                [{"number": 101, "issue_numbers": [50], "changed_files": ["INDEX.md"], "headRefOid": pr_sha}],
                [{"sha": int_sha, "pr_number": 100, "issue_numbers": [50], "changed_files": ["INDEX.md"]}],
                repo_dir=td,
                target_ref="release/2026-12-08",
            )
            self.assertEqual(report["matches"], [])
            self.assertEqual(len(report["overlap_candidates"]), 1)
            self.assertIn("not subsumed", report["overlap_candidates"][0]["verification_reason"])

    def test_real_git_squashed_identical_change_is_superseded_via_merge_tree(self) -> None:
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as td:
            base = self._init_repo(td)
            subprocess.run(["git", "checkout", "-b", "release/2026-12-08"], cwd=td, check=True, capture_output=True)
            with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
                fh.write("LINE1_SAME\nline2\nline3\nline4\nline5\n")
            subprocess.run(["git", "commit", "-am", "integrated (#200)"], cwd=td, check=True, capture_output=True)
            int_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, capture_output=True, text=True, check=True).stdout.strip()

            # Open PR has the exact same change on a separate branch
            subprocess.run(["git", "checkout", "-b", "pr/201", base], cwd=td, check=True, capture_output=True)
            with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
                fh.write("LINE1_SAME\nline2\nline3\nline4\nline5\n")
            subprocess.run(["git", "commit", "-am", "open pr (#201)"], cwd=td, check=True, capture_output=True)
            pr_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, capture_output=True, text=True, check=True).stdout.strip()

            report = diagnose_superseded_integrations(
                [{"number": 201, "issue_numbers": [], "changed_files": ["INDEX.md"], "headRefOid": pr_sha}],
                [{"sha": int_sha, "pr_number": 200, "issue_numbers": [], "changed_files": ["INDEX.md"]}],
                repo_dir=td,
                target_ref="release/2026-12-08",
            )
            self.assertEqual(len(report["matches"]), 1)
            self.assertEqual(report["matches"][0]["verified_via"], "zero_net_diff_merge_tree")
            self.assertEqual(report["overlap_candidates"], [])

    def test_real_git_reverted_integration_is_not_superseded(self) -> None:
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as td:
            base = self._init_repo(td)
            subprocess.run(["git", "checkout", "-b", "release/2026-12-08"], cwd=td, check=True, capture_output=True)
            with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
                fh.write("LINE1_SAME\nline2\nline3\nline4\nline5\n")
            subprocess.run(["git", "commit", "-am", "integrated (#300)"], cwd=td, check=True, capture_output=True)
            int_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, capture_output=True, text=True, check=True).stdout.strip()
            subprocess.run(["git", "revert", "--no-edit", int_sha], cwd=td, check=True, capture_output=True)

            subprocess.run(["git", "checkout", "-b", "pr/301", base], cwd=td, check=True, capture_output=True)
            with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
                fh.write("LINE1_SAME\nline2\nline3\nline4\nline5\n")
            subprocess.run(["git", "commit", "-am", "open pr (#301)"], cwd=td, check=True, capture_output=True)
            pr_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, capture_output=True, text=True, check=True).stdout.strip()

            report = diagnose_superseded_integrations(
                [{"number": 301, "issue_numbers": [], "changed_files": ["INDEX.md"], "headRefOid": pr_sha}],
                [{"sha": int_sha, "pr_number": 300, "issue_numbers": [], "changed_files": ["INDEX.md"]}],
                repo_dir=td,
                target_ref="release/2026-12-08",
            )
            self.assertEqual(report["matches"], [])
            self.assertEqual(len(report["overlap_candidates"]), 1)

    def test_real_git_ancestor_commit_is_superseded(self) -> None:
        import subprocess, tempfile
        with tempfile.TemporaryDirectory() as td:
            self._init_repo(td)
            subprocess.run(["git", "checkout", "-b", "release/2026-12-08"], cwd=td, check=True, capture_output=True)
            with open(f"{td}/INDEX.md", "w", encoding="utf-8") as fh:
                fh.write("LINE1_ANC\nline2\nline3\nline4\nline5\n")
            subprocess.run(["git", "commit", "-am", "integrated (#400)"], cwd=td, check=True, capture_output=True)
            int_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=td, capture_output=True, text=True, check=True).stdout.strip()

            report = diagnose_superseded_integrations(
                [{"number": 401, "issue_numbers": [], "changed_files": ["INDEX.md"], "headRefOid": int_sha}],
                [{"sha": int_sha, "pr_number": 400, "issue_numbers": [], "changed_files": ["INDEX.md"]}],
                repo_dir=td,
                target_ref="release/2026-12-08",
            )
            self.assertEqual(len(report["matches"]), 1)
            self.assertEqual(report["matches"][0]["verified_via"], "commit_ancestor")


if __name__ == "__main__":
    unittest.main()
