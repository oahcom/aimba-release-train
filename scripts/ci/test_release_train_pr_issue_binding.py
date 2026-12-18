"""Unit and bare-git integration tests for the PR-to-Issue binding hard gate."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from gh_transient_retry import enrich_pr_via_rest
from release_train_github import GitHubCLI
from release_train_integration import (
    IntegrationAuditBlockedError,
    _invoke_audit_integrated_commits,
    audit_integrated_commits,
    fetch_release_branch,
    initialize_staging_branch,
)
from release_train_issue_close import (
    _is_permanent_missing_issue_error,
    _parse_closing_issue_refs,
    _url_matches_target_repo,
    extract_issue_numbers_from_text,
    extract_linked_issue_numbers,
    make_github_issue_verifier,
    verify_pr_issue_binding,
)
from release_train_selection import (
    REQUIRED_CHECKS,
    CandidatePR,
    audit_and_replay_integration_branch,
    select_eligible_prs,
)
from release_train_selection_replay import _build_replayed_candidate_prs, _verify_integrated_pr_evidence

REPO = "oahcom/AiMemoryBrainArchitecture"
ALL_GREEN = {name: "success" for name in REQUIRED_CHECKS}


def _make_pr(
    number: int,
    *,
    title: str = "feat: change",
    body: str = "",
    closing_issues: List[int] | None = None,
    created_at: str = "2026-12-12T01:00:00Z",
) -> CandidatePR:
    return CandidatePR(
        number=number,
        title=title,
        head_sha=f"{number:040x}",
        created_at=created_at,
        is_draft=False,
        labels=[],
        checks=dict(ALL_GREEN),
        comments=[],
        base_branch="main",
        body=body,
        closing_issues=list(closing_issues or []),
    )


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), text=True, capture_output=True, check=True)
    return proc.stdout.strip()


class TestPrIssueBindingUnit(unittest.TestCase):
    def test_extract_linked_issue_numbers_supports_all_formats_and_filters_self_and_cross_repo(self) -> None:
        self.assertEqual(
            extract_linked_issue_numbers("fix: align crosswalk (Issue #101)", "", repo_name=REPO, pr_number=500),
            [101],
        )
        body = (
            "Closes #102\n"
            "Fixes: #103, #104 and oahcom/AiMemoryBrainArchitecture#105\n"
            "Resolves #106\n"
            "Refs #107\n"
            "Part of #108\n"
            "See https://github.com/oahcom/AiMemoryBrainArchitecture/issues/109\n"
            "Cross-repo Fixes other/repo#999 and https://github.com/other/repo/issues/888\n"
            "Self Closes #500\n"
            "Mentions PR #4030 and bare (#4042)\n"
        )
        self.assertEqual(
            extract_linked_issue_numbers("", body, repo_name=REPO, pr_number=500),
            [109, 102, 103, 104, 105, 106, 107, 108],
        )

    def test_markdown_code_and_html_comment_spoofing_rejected_fail_closed(self) -> None:
        spoofed_bodies = [
            ("html_comment", "<!-- Closes #101 -->"),
            ("backtick_fence", "```markdown\nCloses #102\n```"),
            ("tilde_fence", "~~~\nFixes #103\n~~~"),
            ("indented_code_spaces", "    Resolves #104"),
            ("indented_code_tab", "\tRefs #104"),
            ("inline_code_clause", "Example: `Closes #105`"),
            ("inline_code_hash", "Resolves `#105`"),
            ("inline_code_double_backtick", "``Part of #105``"),
            ("url_in_html_comment", f"<!-- https://github.com/{REPO}/issues/106 -->"),
            ("url_in_backtick_fence", f"```\nhttps://github.com/{REPO}/issues/106\n```"),
            ("url_in_tilde_fence", f"~~~\nhttps://github.com/{REPO}/issues/106\n~~~"),
            ("url_in_inline_code", f"`https://github.com/{REPO}/issues/106`"),
            ("unclosed_html_comment", "<!-- hidden\nCloses #107"),
            ("unclosed_backtick_fence", "```python\nCloses #108"),
            ("unclosed_tilde_fence", "~~~\nFixes #109"),
        ]
        for label, body in spoofed_bodies:
            with self.subTest(label=label):
                self.assertEqual(extract_linked_issue_numbers("", body, repo_name=REPO, pr_number=500), [])
                ok, reason = verify_pr_issue_binding(
                    pr_number=500,
                    body=body,
                    repo_name=REPO,
                    issue_verifier=lambda _n: (True, "ok"),
                )
                self.assertFalse(ok)
                self.assertIn("missing_linked_issue", reason)

        # Legitimate prose outside closed comments/fences still extracts cleanly
        mixed_body = (
            "<!-- Closes #901 -->\n"
            "```\nFixes #902\n```\n"
            "~~~\nRefs #903\n~~~\n"
            "    Resolves #904\n"
            "Inline `Closes #905` and Fixes `#906`\n"
            "Closes #201\n"
        )
        self.assertEqual(extract_linked_issue_numbers("", mixed_body, repo_name=REPO, pr_number=500), [201])

    def test_empty_repo_name_cross_repo_refs_fail_closed(self) -> None:
        cases = [
            ("cross_repo_shorthand", "Fixes other/repo#42", None),
            ("cross_repo_url", "See https://github.com/other/repo/issues/42", None),
            (
                "cross_repo_closing_ref_repo",
                "",
                [{"number": 42, "repository": {"nameWithOwner": "other/repo"}}],
            ),
            (
                "cross_repo_closing_ref_url",
                "",
                [{"number": 42, "url": "https://github.com/other/repo/issues/42"}],
            ),
        ]
        for label, body, closing_refs in cases:
            with self.subTest(label=label):
                self.assertEqual(
                    extract_linked_issue_numbers("", body, repo_name="", closing_issue_refs=closing_refs, pr_number=500),
                    [],
                )
                ok, reason = verify_pr_issue_binding(
                    pr_number=500,
                    body=body,
                    closing_issue_refs=closing_refs,
                    repo_name="",
                    issue_verifier=lambda _n: (True, "ok"),
                )
                self.assertFalse(ok)
                self.assertIn("missing_linked_issue", reason)

        # _build_replayed_candidate_prs enforces repo_name filtering on closingIssuesReferences
        replayed = [{
            "replayed_sha": "d" * 40,
            "pr_meta": {
                "number": 777,
                "title": "feat: replayed",
                "headRefOid": "d" * 40,
                "createdAt": "2026-12-12T01:00:00Z",
                "body": "",
                "closingIssuesReferences": [
                    {"number": 42, "repository": {"nameWithOwner": "other/repo"}},
                    {"number": 88, "repository": {"nameWithOwner": REPO}},
                ],
            },
        }]
        prs_with_repo = _build_replayed_candidate_prs(replayed, "release/2026-12-12", {}, CandidatePR, repo_name=REPO)
        self.assertEqual(prs_with_repo[0].closing_issues, [88])
        prs_empty_repo = _build_replayed_candidate_prs(replayed, "release/2026-12-12", {}, CandidatePR, repo_name="")
        self.assertEqual(prs_empty_repo[0].closing_issues, [])

    def test_closing_issue_ref_without_repo_or_url_fails_closed_when_repo_non_empty(self) -> None:
        verifier_calls: List[int] = []

        def fake_verifier(issue_num: int) -> tuple[bool, str]:
            verifier_calls.append(issue_num)
            return (False, "not_found")

        ok, reason = verify_pr_issue_binding(
            pr_number=510,
            body="",
            closing_issue_refs=[{"number": 999}],
            repo_name=REPO,
            issue_verifier=fake_verifier,
        )
        self.assertFalse(ok)
        self.assertIn("missing_linked_issue", reason)
        self.assertEqual(verifier_calls, [])

        # With matching text ref, missing identity in closing_issue_refs must NOT short-circuit past issue_verifier
        ok2, reason2 = verify_pr_issue_binding(
            pr_number=511,
            body="Closes #999",
            closing_issue_refs=[{"number": 999}],
            repo_name=REPO,
            issue_verifier=fake_verifier,
        )
        self.assertFalse(ok2)
        self.assertIn("linked_issue_not_found_or_is_pr", reason2)
        self.assertEqual(verifier_calls, [999])

    def test_issue_verifier_does_not_negative_cache_transient_gone_or_410_request_id(self) -> None:
        gh = GitHubCLI(REPO)
        attempts: Dict[int, int] = {501: 0, 502: 0, 503: 0, 504: 0}

        def fake_retry(args: List[str], **_kwargs: Any) -> str:
            issue_num = int(args[-1].rsplit("/", 1)[-1])
            attempts[issue_num] += 1
            if issue_num == 501:
                if attempts[501] == 1:
                    raise RuntimeError("Post https://api.github.com/repos/...: connection gone")
                return json.dumps({"number": 501, "state": "open"})
            if issue_num == 502:
                if attempts[502] == 1:
                    raise RuntimeError("HTTP 502 Bad Gateway (request-id: 41099)")
                return json.dumps({"number": 502, "state": "open"})
            if issue_num == 503:
                raise RuntimeError("gh: This issue was deleted (HTTP 410)")
            if issue_num == 504:
                raise RuntimeError("gh: Not Found (HTTP 404)")
            raise AssertionError(f"Unexpected args: {args}")

        with mock.patch.object(gh, "_run_with_transient_retry", side_effect=fake_retry):
            verifier = make_github_issue_verifier(gh)
            assert verifier is not None

            # Transient errors containing "gone" or "410" must NOT be negative-cached and must recover on retry
            self.assertEqual(verifier(501), (False, "api_error:RuntimeError"))
            self.assertEqual(verifier(501), (True, "ok"))
            self.assertEqual(attempts[501], 2)

            self.assertEqual(verifier(502), (False, "api_error:RuntimeError"))
            self.assertEqual(verifier(502), (True, "ok"))
            self.assertEqual(attempts[502], 2)

            # Explicit HTTP 410 and HTTP 404 ARE negative-cached
            self.assertEqual(verifier(503), (False, "not_found"))
            self.assertEqual(verifier(503), (False, "not_found"))
            self.assertEqual(attempts[503], 1)

            self.assertEqual(verifier(504), (False, "not_found"))
            self.assertEqual(verifier(504), (False, "not_found"))
            self.assertEqual(attempts[504], 1)

    def test_custom_issue_verifier_adapter_caches_only_success_and_permanent_failures(self) -> None:
        attempts: Dict[int, int] = {601: 0, 602: 0, 603: 0, 604: 0}

        class _CustomGH:
            repo = REPO

            def verify_issue_exists(self, issue_num: int) -> tuple[bool, str]:
                attempts[issue_num] += 1
                if issue_num == 601:
                    if attempts[601] == 1:
                        return (False, "api_error:RuntimeError")
                    return (True, "issue")
                if issue_num == 602:
                    return (False, "not_found")
                if issue_num == 603:
                    return (False, "is_pull_request")
                if issue_num == 604:
                    return (False, "number_mismatch")
                raise AssertionError(f"Unexpected issue number: {issue_num}")

        verifier = make_github_issue_verifier(_CustomGH())
        assert verifier is not None

        # Transient custom adapter error must NOT be negative-cached; subsequent success recovers and caches
        self.assertEqual(verifier(601), (False, "api_error:RuntimeError"))
        self.assertEqual(attempts[601], 1)
        self.assertEqual(verifier(601), (True, "issue"))
        self.assertEqual(attempts[601], 2)
        self.assertEqual(verifier(601), (True, "issue"))
        self.assertEqual(attempts[601], 2)

        # Permanent missing/invalid reasons ARE negative-cached without re-invoking custom adapter
        self.assertEqual(verifier(602), (False, "not_found"))
        self.assertEqual(verifier(602), (False, "not_found"))
        self.assertEqual(attempts[602], 1)

        self.assertEqual(verifier(603), (False, "is_pull_request"))
        self.assertEqual(verifier(603), (False, "is_pull_request"))
        self.assertEqual(attempts[603], 1)

        self.assertEqual(verifier(604), (False, "number_mismatch"))
        self.assertEqual(verifier(604), (False, "number_mismatch"))
        self.assertEqual(attempts[604], 1)

    def test_custom_issue_verifier_adapter_rejects_non_bool_and_malformed_results_without_caching(self) -> None:
        malformed_cases: List[tuple[str, Any]] = [
            ("int_one", 1),
            ("str_yes", "yes"),
            ("list_truthy", ["x"]),
            ("none", None),
            ("tuple_int_flag", (1, "ok")),
            ("tuple_str_flag", ("yes", "ok")),
            ("tuple_int_flag_none", (1, None)),
            ("tuple_str_flag_none", ("yes", None)),
            ("tuple_single_elem", (True,)),
            ("tuple_three_elems", (True, "ok", "extra")),
        ]
        for idx, (label, bad_return) in enumerate(malformed_cases, start=700):
            with self.subTest(label=label, bad_return=bad_return):
                responses: List[Any] = [bad_return, True]
                calls = 0

                class _BadCustomGH:
                    repo = REPO

                    def verify_issue_exists(self, _issue_num: int) -> Any:
                        nonlocal calls
                        calls += 1
                        return responses.pop(0)

                verifier = make_github_issue_verifier(_BadCustomGH())
                assert verifier is not None
                self.assertEqual(verifier(idx), (False, "invalid_issue_verifier_result"))
                self.assertEqual(calls, 1)
                # Subsequent strict True succeeds and is positively cached
                self.assertEqual(verifier(idx), (True, "ok"))
                self.assertEqual(calls, 2)
                self.assertEqual(verifier(idx), (True, "ok"))
                self.assertEqual(calls, 2)

        # Bare False returns issue_verification_failed and is NOT negatively cached
        bare_false_responses: List[Any] = [False, True]
        bare_false_calls = 0

        class _BareFalseGH:
            repo = REPO

            def verify_issue_exists(self, _issue_num: int) -> Any:
                nonlocal bare_false_calls
                bare_false_calls += 1
                return bare_false_responses.pop(0)

        false_verifier = make_github_issue_verifier(_BareFalseGH())
        assert false_verifier is not None
        self.assertEqual(false_verifier(799), (False, "issue_verification_failed"))
        self.assertEqual(bare_false_calls, 1)
        self.assertEqual(false_verifier(799), (True, "ok"))
        self.assertEqual(bare_false_calls, 2)

        # Strict bool tuples with None detail: (True, None) passes & caches; (False, None) rejects without negative cache
        tuple_none_calls: Dict[int, int] = {797: 0, 798: 0}

        class _TupleNoneGH:
            repo = REPO

            def verify_issue_exists(self, issue_num: int) -> Any:
                tuple_none_calls[issue_num] += 1
                if issue_num == 797:
                    return (True, None)
                if issue_num == 798:
                    return (False, None)
                raise AssertionError(f"Unexpected issue number: {issue_num}")

        tuple_none_verifier = make_github_issue_verifier(_TupleNoneGH())
        assert tuple_none_verifier is not None
        ok_true, _ = tuple_none_verifier(797)
        self.assertIs(ok_true, True)
        ok_true_cached, _ = tuple_none_verifier(797)
        self.assertIs(ok_true_cached, True)
        self.assertEqual(tuple_none_calls[797], 1)

        ok_false, _ = tuple_none_verifier(798)
        self.assertIs(ok_false, False)
        ok_false_retry, _ = tuple_none_verifier(798)
        self.assertIs(ok_false_retry, False)
        self.assertEqual(tuple_none_calls[798], 2)

    def test_replayed_candidate_prs_filters_cross_repo_and_unattributed_closing_refs(self) -> None:
        replayed = [{
            "replayed_sha": "e" * 40,
            "pr_meta": {
                "number": 778,
                "title": "feat: replayed with mixed closing refs",
                "headRefOid": "e" * 40,
                "createdAt": "2026-12-12T01:00:00Z",
                "body": "",
                "closingIssuesReferences": [
                    {"number": 41, "repository": {"nameWithOwner": "other/repo"}},
                    {"number": 42, "url": "https://github.com/other/repo/issues/42"},
                    {"number": 43},
                    {"number": 88, "repository": {"nameWithOwner": REPO}},
                    {"number": 89, "url": f"https://github.com/{REPO}/issues/89"},
                ],
            },
        }]
        prs = _build_replayed_candidate_prs(replayed, "release/2026-12-12", {}, CandidatePR, repo_name=REPO)
        self.assertEqual(prs[0].closing_issues, [88, 89])

    def test_zero_issue_pr_is_blocked_fail_closed(self) -> None:
        prs = [
            _make_pr(4046, title="fix(bmcp): align crosswalk", body="no-issue-required\nRelated issue(s): NONE"),
            _make_pr(4024, title="docs(pure-arch): cleanup", body="Mentions PR #3184 only."),
            _make_pr(501, title="fix: self ref", body="Closes #501"),
        ]
        elig, skipped = select_eligible_prs(
            prs,
            require_review_evidence=False,
            require_linked_issue=True,
            issue_verifier=lambda n: (True, "ok"),
            repo_name=REPO,
        )
        self.assertEqual(elig, [])
        self.assertEqual([n for n, _ in skipped], [501, 4024, 4046])
        for _, reason in skipped:
            self.assertIn("missing_linked_issue", reason)

    def test_pr_referencing_another_pr_or_nonexistent_issue_is_blocked(self) -> None:
        gh = GitHubCLI(REPO)

        def fake_run(args: List[str], **_kwargs: Any) -> str:
            if args == ["gh", "api", f"repos/{REPO}/issues/4042"]:
                return json.dumps({"number": 4042, "state": "open", "pull_request": {"url": "https://api.github.com/pulls/4042"}})
            if args == ["gh", "api", f"repos/{REPO}/issues/999999"]:
                raise RuntimeError("Command failed (1): gh api ...\ngh: Not Found (HTTP 404)")
            raise AssertionError(f"Unexpected command: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            verifier = make_github_issue_verifier(gh)
            assert verifier is not None
            prs = [
                _make_pr(601, body="Closes #4042"),
                _make_pr(602, body="Fixes #999999"),
            ]
            elig, skipped = select_eligible_prs(
                prs,
                require_review_evidence=False,
                require_linked_issue=True,
                issue_verifier=verifier,
                repo_name=REPO,
            )

        self.assertEqual(elig, [])
        reasons = dict(skipped)
        self.assertIn("linked_issue_not_found_or_is_pr", reasons[601])
        self.assertIn("is_pull_request", reasons[601])
        self.assertIn("linked_issue_not_found_or_is_pr", reasons[602])
        self.assertIn("not_found", reasons[602])

    def test_single_pr_with_valid_issue_and_two_prs_sharing_same_issue_both_pass(self) -> None:
        gh = GitHubCLI(REPO)
        api_calls: List[str] = []

        def fake_run(args: List[str], **_kwargs: Any) -> str:
            if args[:2] == ["gh", "api"]:
                api_calls.append(args[2])
                if args[2] == f"repos/{REPO}/issues/3426":
                    return json.dumps({"number": 3426, "state": "closed", "title": "Telemetry bounds"})
                if args[2] == f"repos/{REPO}/issues/4041":
                    return json.dumps({"number": 4041, "state": "open", "title": "Merge-base uniqueness"})
            raise AssertionError(f"Unexpected command: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            verifier = make_github_issue_verifier(gh)
            assert verifier is not None
            prs = [
                _make_pr(701, title="fix: part 1", body="Part of #3426", created_at="2026-12-12T01:00:00Z"),
                _make_pr(702, title="fix: part 2", body="Refs https://github.com/oahcom/AiMemoryBrainArchitecture/issues/3426", created_at="2026-12-12T02:00:00Z"),
                _make_pr(703, title="fix: single", body="Fixes #4041", created_at="2026-12-12T03:00:00Z"),
                _make_pr(704, title="fix: graphql closing", body="", closing_issues=[4041], created_at="2026-12-12T04:00:00Z"),
            ]
            elig, skipped = select_eligible_prs(
                prs,
                require_review_evidence=False,
                require_linked_issue=True,
                issue_verifier=verifier,
                repo_name=REPO,
            )

        self.assertEqual(skipped, [])
        self.assertEqual([p.number for p in elig], [701, 702, 703, 704])
        # #3426 is memoized across PR #701 and PR #702; #4041 is verified once for #703 and hits the memoized verifier cache for #704
        self.assertEqual(api_calls, [f"repos/{REPO}/issues/3426", f"repos/{REPO}/issues/4041"])

    def test_closing_issues_and_refs_cannot_bypass_issue_verifier(self) -> None:
        gh = GitHubCLI(REPO)
        api_calls: List[str] = []

        def fake_run(args: List[str], **_kwargs: Any) -> str:
            api_calls.append(args[2])
            if args[2] == f"repos/{REPO}/issues/4042":
                return json.dumps({"number": 4042, "state": "open", "pull_request": {"url": "https://api.github.com/pulls/4042"}})
            if args[2] == f"repos/{REPO}/issues/999999":
                raise RuntimeError("gh: Not Found (HTTP 404)")
            raise AssertionError(f"Unexpected command: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            verifier = make_github_issue_verifier(gh)
            assert verifier is not None

            # closing_issue_refs pointing to a PR number MUST be blocked by issue_verifier
            ok_pr_ref, reason_pr_ref = verify_pr_issue_binding(
                pr_number=810,
                body="",
                closing_issue_refs=[{"number": 4042, "repository": {"nameWithOwner": REPO}}],
                repo_name=REPO,
                issue_verifier=verifier,
            )
            self.assertFalse(ok_pr_ref)
            self.assertIn("linked_issue_not_found_or_is_pr", reason_pr_ref)
            self.assertIn("is_pull_request", reason_pr_ref)

            # closing_issue_refs pointing to a nonexistent issue MUST be blocked by issue_verifier
            ok_missing_ref, reason_missing_ref = verify_pr_issue_binding(
                pr_number=811,
                body="",
                closing_issue_refs=[{"number": 999999, "url": f"https://github.com/{REPO}/issues/999999"}],
                repo_name=REPO,
                issue_verifier=verifier,
            )
            self.assertFalse(ok_missing_ref)
            self.assertIn("linked_issue_not_found_or_is_pr", reason_missing_ref)
            self.assertIn("not_found", reason_missing_ref)

            # closing_issues pointing to a PR number or nonexistent issue MUST also go through issue_verifier (cached)
            ok_closing_list, reason_closing_list = verify_pr_issue_binding(
                pr_number=812,
                body="",
                closing_issues=[4042, 999999],
                repo_name=REPO,
                issue_verifier=verifier,
            )
            self.assertFalse(ok_closing_list)
            self.assertIn("is_pull_request", reason_closing_list)
            self.assertIn("not_found", reason_closing_list)

            # Self-reference only in closing_issue_refs fails closed without hitting verifier
            ok_self_ref, reason_self_ref = verify_pr_issue_binding(
                pr_number=813,
                body="",
                closing_issue_refs=[{"number": 813, "repository": {"nameWithOwner": REPO}}],
                repo_name=REPO,
                issue_verifier=verifier,
            )
            self.assertFalse(ok_self_ref)
            self.assertIn("missing_linked_issue", reason_self_ref)
            self.assertIn("cannot reference itself", reason_self_ref)

        self.assertEqual(api_calls, [f"repos/{REPO}/issues/4042", f"repos/{REPO}/issues/999999"])

    def test_closing_issues_and_refs_fail_closed_when_issue_verifier_is_none(self) -> None:
        ok_list, reason_list = verify_pr_issue_binding(
            pr_number=820,
            body="",
            closing_issues=[4041],
            repo_name=REPO,
            issue_verifier=None,
        )
        self.assertFalse(ok_list)
        self.assertIn("linked_issue_verifier_unavailable", reason_list)

        ok_refs, reason_refs = verify_pr_issue_binding(
            pr_number=821,
            body="",
            closing_issue_refs=[{"number": 4041, "repository": {"nameWithOwner": REPO}}],
            repo_name=REPO,
            issue_verifier=None,
        )
        self.assertFalse(ok_refs)
        self.assertIn("linked_issue_verifier_unavailable", reason_refs)

    def test_valid_same_repo_closing_issue_refs_verified_and_cached(self) -> None:
        gh = GitHubCLI(REPO)
        api_calls: List[str] = []

        def fake_run(args: List[str], **_kwargs: Any) -> str:
            api_calls.append(args[2])
            if args[2] == f"repos/{REPO}/issues/4041":
                return json.dumps({"number": 4041, "state": "open"})
            raise AssertionError(f"Unexpected command: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            verifier = make_github_issue_verifier(gh)
            assert verifier is not None
            ref = [{"number": 4041, "repository": {"nameWithOwner": REPO}}]
            ok1, reason1 = verify_pr_issue_binding(
                pr_number=830,
                body="",
                closing_issue_refs=ref,
                repo_name=REPO,
                issue_verifier=verifier,
            )
            ok2, reason2 = verify_pr_issue_binding(
                pr_number=831,
                body="",
                closing_issue_refs=ref,
                repo_name=REPO,
                issue_verifier=verifier,
            )
        self.assertTrue(ok1)
        self.assertEqual(reason1, "linked_issue:#4041")
        self.assertTrue(ok2)
        self.assertEqual(reason2, "linked_issue:#4041")
        self.assertEqual(api_calls, [f"repos/{REPO}/issues/4041"])

    def test_url_matches_target_repo_rejects_non_github_hosts_and_userinfo(self) -> None:
        norm_repo = REPO.lower()
        self.assertTrue(_url_matches_target_repo(f"https://github.com/{REPO}/issues/17", norm_repo))
        self.assertTrue(_url_matches_target_repo(f"http://GITHUB.COM/{REPO.upper()}/issues/17", norm_repo))
        for bad_url in (
            f"https://evil.example/{REPO}/issues/17",
            f"https://github.com.evil.example/{REPO}/issues/17",
            f"https://user@github.com/{REPO}/issues/17",
            f"https://user:pass@github.com/{REPO}/issues/17",
            f"ftp://github.com/{REPO}/issues/17",
            f"https://github.com/{REPO}/issues/17",
        ):
            target = "" if bad_url == f"https://github.com/{REPO}/issues/17" else norm_repo
            with self.subTest(bad_url=bad_url, target=target):
                self.assertFalse(_url_matches_target_repo(bad_url, target))
        self.assertEqual(
            _parse_closing_issue_refs([{"number": 17, "url": f"https://evil.example/{REPO}/issues/17"}], REPO),
            [],
        )

    def test_parse_closing_issue_refs_empty_target_repo_fails_closed(self) -> None:
        self.assertEqual(_parse_closing_issue_refs([{"number": 42}], ""), [])
        self.assertEqual(
            _parse_closing_issue_refs([{"number": 42, "repository": {"nameWithOwner": REPO}}], ""),
            [],
        )
        ok, reason = verify_pr_issue_binding(
            pr_number=840,
            body="",
            closing_issue_refs=[{"number": 42}],
            repo_name="",
            issue_verifier=lambda _n: (True, "ok"),
        )
        self.assertFalse(ok)
        self.assertIn("missing_linked_issue", reason)

    def test_verify_pr_issue_binding_handles_none_and_unexpected_closing_issues_safely(self) -> None:
        ok_none_with_body, reason_none_with_body = verify_pr_issue_binding(
            pr_number=850,
            body="Closes #42",
            closing_issues=None,
            repo_name=REPO,
            issue_verifier=lambda n: (True, "ok") if n == 42 else (False, "not_found"),
        )
        self.assertTrue(ok_none_with_body)
        self.assertEqual(reason_none_with_body, "linked_issue:#42")

        for bad_closing in (None, "42", 42, {"number": 42}):
            with self.subTest(closing_issues=bad_closing):
                ok, reason = verify_pr_issue_binding(
                    pr_number=851,
                    body="",
                    closing_issues=bad_closing,  # type: ignore[arg-type]
                    repo_name=REPO,
                    issue_verifier=lambda _n: (True, "ok"),
                )
                self.assertFalse(ok)
                self.assertIn("missing_linked_issue", reason)

    def test_is_permanent_missing_issue_error_strict_github_http_semantics(self) -> None:
        for permanent_msg in (
            "gh: Not Found (HTTP 404)",
            "Command failed (1): gh api repos/o/r/issues/1\ngh: Not Found (HTTP 404)",
            "gh: This issue was deleted (HTTP 410)",
            "HTTP 404: Not Found",
            "HTTP/1.1 404 Not Found",
            "HTTP/2 410 Gone",
            "HTTP 410: Gone",
        ):
            with self.subTest(permanent_msg=permanent_msg):
                self.assertTrue(_is_permanent_missing_issue_error(permanent_msg))

        for non_permanent_msg in (
            "",
            "proxy returned 404 not found in cache",
            "ticket 410 gone from board",
            "See docs about HTTP 404 handling",
            "warning: HTTP 410 deprecation notice",
            "500 Internal Server Error: gh: Not Found (HTTP 404)",
            "HTTP/1.1 503 Service Unavailable\ngh: Not Found (HTTP 404)",
            "403 Forbidden (HTTP 404)",
            "HTTP 502 Bad Gateway (request-id: 41099)",
        ):
            with self.subTest(non_permanent_msg=non_permanent_msg):
                self.assertFalse(_is_permanent_missing_issue_error(non_permanent_msg))

    def test_mixed_pr_and_valid_issue_passes_and_missing_verifier_fails_closed(self) -> None:
        ok, reason = verify_pr_issue_binding(
            pr_number=801,
            body="Refs #4042, #3426",
            repo_name=REPO,
            issue_verifier=lambda n: (True, "ok") if n == 3426 else (False, "is_pull_request"),
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "linked_issue:#3426")

        ok_no_verifier, reason_no_verifier = verify_pr_issue_binding(
            pr_number=802,
            body="Refs #3426",
            repo_name=REPO,
            issue_verifier=None,
        )
        self.assertFalse(ok_no_verifier)
        self.assertIn("linked_issue_verifier_unavailable", reason_no_verifier)

    def test_list_ready_prs_and_rest_fallback_populate_body_and_closing_issues(self) -> None:
        gh = GitHubCLI(REPO)
        metadata = [{
            "number": 901, "title": "fix: test", "headRefOid": "a" * 40, "baseRefName": "main",
            "isDraft": False, "labels": [], "createdAt": "2026-12-12T00:00:00Z", "updatedAt": "2026-12-12T00:00:00Z",
        }]

        def fake_run(args: List[str], **_kwargs: Any) -> str:
            if args[1:3] == ["pr", "list"]:
                return json.dumps(metadata)
            if args[1:3] == ["pr", "view"]:
                return json.dumps({
                    "headRefOid": "a" * 40,
                    "body": "Part of #3426",
                    "closingIssuesReferences": [
                        {"number": 4041, "repository": {"nameWithOwner": REPO}},
                        {"number": 77, "repository": {"nameWithOwner": "other/repo"}},
                    ],
                    "statusCheckRollup": [{"name": REQUIRED_CHECKS[0], "conclusion": "success"}],
                    "comments": [],
                })
            raise AssertionError(args)

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            cands = gh.list_ready_prs()
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].body, "Part of #3426")
        self.assertEqual(cands[0].closing_issues, [4041])

        def fake_rest_run(args: List[str]) -> str:
            url = args[-1]
            if url.endswith("/pulls/902"):
                return json.dumps({"head": {"sha": "b" * 40}, "body": "Fixes #4041"})
            if "check-runs" in url:
                return json.dumps([{"check_runs": []}])
            if "/status?" in url:
                return json.dumps([{"statuses": []}])
            return json.dumps([[]])

        rest_payload = enrich_pr_via_rest(REPO, 902, fake_rest_run)
        self.assertEqual(rest_payload["body"], "Fixes #4041")

    def test_verify_integrated_pr_evidence_rejects_missing_issue(self) -> None:
        meta = {
            "number": 4046,
            "title": "fix(bmcp): no issue",
            "body": "no-issue-required",
            "mergedAt": "2026-12-12T01:00:00Z",
            "headRefOid": "c" * 40,
            "comments": [],
        }
        ok, reason = _verify_integrated_pr_evidence(
            meta,
            gh=mock.Mock(repo=REPO),
            repo=REPO,
            tmpdir="/tmp",
            verify_review_evidence_fn=lambda *_a, **_k: (True, "ok"),
            integration_sess_verifier=None,
            issue_verifier=lambda _n: (True, "ok"),
        )
        self.assertFalse(ok)
        self.assertIn("missing_linked_issue", reason)

    def test_bare_git_integration_audit_blocks_unlinked_pr_and_allows_linked_pr(self) -> None:
        today = "release/2026-12-12"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            origin, work, clone = root / "origin.git", root / "work", root / "clone"
            _git(root, "init", "--bare", "-b", "main", str(origin))
            _git(root, "clone", "-q", str(origin), str(work))
            _git(work, "config", "user.email", "t@example.invalid")
            _git(work, "config", "user.name", "Test")
            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", "base.txt")
            _git(work, "commit", "-q", "-m", "chore: base")
            main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "-q", "origin", "main")

            _git(work, "checkout", "-q", "-b", today)
            (work / "ok.txt").write_text("ok\n", encoding="utf-8")
            _git(work, "add", "ok.txt")
            _git(work, "commit", "-q", "-m", "fix: linked (#701)")
            sha_ok = _git(work, "rev-parse", "HEAD")

            (work / "bad.txt").write_text("bad\n", encoding="utf-8")
            _git(work, "add", "bad.txt")
            _git(work, "commit", "-q", "-m", "fix: unlinked (#702)")
            sha_bad = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "-q", "origin", today)

            _git(root, "clone", "-q", str(origin), str(clone))
            _git(clone, "config", "user.email", "t@example.invalid")
            _git(clone, "config", "user.name", "Test")

            metas: Dict[int, Dict[str, Any]] = {
                701: {
                    "number": 701, "title": "fix: linked", "body": "Part of #3426",
                    "state": "MERGED", "mergedAt": "2026-12-12T01:00:00Z", "baseRefName": today,
                    "headRefOid": sha_ok, "mergeCommit": {"oid": sha_ok}, "comments": [], "labels": [],
                    "statusCheckRollup": [], "createdAt": "2026-12-12T00:30:00Z", "closingIssuesReferences": [],
                },
                702: {
                    "number": 702, "title": "fix: unlinked", "body": "no-issue-required",
                    "state": "MERGED", "mergedAt": "2026-12-12T02:00:00Z", "baseRefName": today,
                    "headRefOid": sha_bad, "mergeCommit": {"oid": sha_bad}, "comments": [], "labels": [],
                    "statusCheckRollup": [], "createdAt": "2026-12-12T01:30:00Z", "closingIssuesReferences": [],
                },
            }

            class _FakeGH:
                repo = REPO

                def _git_remote(self, args: List[str], cwd: str | None = None) -> str:
                    return _git(Path(cwd or clone), *args)

                def _run(self, cmd: List[str], cwd: str | None = None) -> str:
                    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True).stdout

                def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Dict[str, Any]:
                    return metas[pr_num]

                def verify_issue_exists(self, issue_num: int) -> tuple[bool, str]:
                    return (True, "ok") if issue_num == 3426 else (False, "not_found")

                def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
                    return []

            with self.assertRaises(IntegrationAuditBlockedError) as ctx:
                audit_and_replay_integration_branch(
                    _FakeGH(), REPO, str(clone), main_sha, today, "staging/test", [],
                    timeout_per_pr=30, integration_sess_verifier=None, ejected=[],
                    push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                    audit_integrated_commits_fn=audit_integrated_commits,
                    invoke_audit_fn=_invoke_audit_integrated_commits,
                    emit_diagnostics_fn=lambda *_a, **_k: {},
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_k: None,
                    resolve_pr_number_by_commit_sha_fn=lambda *_a, **_k: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    verify_review_evidence_fn=lambda *_a, **_k: (True, "ok"),
                    isolate_unverified=False,
                    defer_ci_to_promotion=True,
                )
            self.assertIn("missing_linked_issue", str(ctx.exception))
            self.assertIn("#702", str(ctx.exception))

            ejected: List[Dict[str, Any]] = []
            _head, replayed = audit_and_replay_integration_branch(
                _FakeGH(), REPO, str(clone), main_sha, today, "staging/test-iso", [],
                timeout_per_pr=30, integration_sess_verifier=None, ejected=ejected,
                push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=_invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_k: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_k: None,
                wait_for_checks_fn=lambda *_a, **_k: (True, []),
                verify_review_evidence_fn=lambda *_a, **_k: (True, "ok"),
                isolate_unverified=True,
                defer_ci_to_promotion=True,
            )
            self.assertEqual([p.number for p in replayed], [701])
            self.assertEqual([e["number"] for e in ejected], [702])


class TestPrIssueBindingHardeningRegressions(unittest.TestCase):
    def test_verify_pr_issue_binding_strict_verifier_fail_closed_on_truthy_and_exception(self) -> None:
        def _raising_verifier(_n: int) -> Any:
            raise RuntimeError("boom")

        for label, bad_verifier in (
            ("truthy_str_false", lambda _n: ("false", "x")),
            ("truthy_int_one", lambda _n: (1, "x")),
            ("bare_true", lambda _n: True),
            ("raising_exception", _raising_verifier),
        ):
            with self.subTest(label=label):
                ok, reason = verify_pr_issue_binding(
                    pr_number=500,
                    body="Closes #101",
                    repo_name=REPO,
                    issue_verifier=bad_verifier,  # type: ignore[arg-type]
                )
                self.assertFalse(ok)
                self.assertIn("linked_issue_not_found_or_is_pr", reason)

    def test_github_api_verifier_rejects_boolean_number_true_for_issue_1(self) -> None:
        gh = GitHubCLI(REPO)
        with mock.patch.object(gh, "_run_with_transient_retry", return_value=json.dumps({"number": True, "state": "open"})):
            verifier = make_github_issue_verifier(gh)
            assert verifier is not None
            self.assertEqual(verifier(1), (False, "number_mismatch"))

    def test_markdown_strip_fenced_html_comment_and_unclosed_inline_backtick(self) -> None:
        # Fenced code block containing <!-- must not swallow subsequent prose
        body_fence_comment = "```html\n<!--\n```\nCloses #201\n```html\n-->\n```\n"
        self.assertEqual(extract_linked_issue_numbers("", body_fence_comment, repo_name=REPO, pr_number=500), [201])

        # Unclosed inline backtick must fail-closed to end-of-line without swallowing next line
        body_unclosed_tick = "Example `Closes #105\nCloses #202\n"
        self.assertEqual(extract_linked_issue_numbers("", body_unclosed_tick, repo_name=REPO, pr_number=500), [202])
        self.assertEqual(extract_linked_issue_numbers("", "Example `Closes #105", repo_name=REPO, pr_number=500), [])

    def test_issue_184_and_192_parsers_are_canonical_and_consistent(self) -> None:
        body = (
            "<!-- Refs #901 -->\n"
            "```\nFixes #902\n```\n"
            "Unclosed `Closes #903\n"
            "Refs #401\n"
            "- Related issue(s): #402, other/repo#999\n"
            "| #403 | YES | evidence.md |\n"
        )
        self.assertEqual(
            extract_linked_issue_numbers("", body, repo_name=REPO, pr_number=500),
            extract_issue_numbers_from_text(body, exclude_pr=500, repo_name=REPO),
        )
        self.assertEqual(extract_issue_numbers_from_text(body, exclude_pr=500, repo_name=REPO), [401, 402, 403])


if __name__ == "__main__":
    unittest.main()
