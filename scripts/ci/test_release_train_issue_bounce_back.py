"""Unit tests for PR + original Issue dual bounce-back on release-train ejection."""
from __future__ import annotations

import json
import sys
import textwrap
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _CI_DIR.parent.parent
for _path in (str(_REPO_ROOT), str(_CI_DIR)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from scripts.ci.release_train_github import GitHubCLI
from scripts.ci.release_train_issue_bounce_back import (
    _bounce_back_marker,
    _parse_paginated_comments,
)
from scripts.ci.release_train_issue_close import (
    ISSUE_BOUNCE_BACK_LABEL,
    bounce_back_issue,
    bounce_back_linked_issues,
    extract_issue_numbers_from_text,
    fetch_pr_linked_issues,
)
from scripts.ci.release_train_owner_rejection import notify_rejected_integrated_prs


class FakeBounceGH:
    def __init__(
        self,
        *,
        issues: Dict[int, Dict[str, Any]],
        pr_payload: Dict[str, Any],
        comments: Dict[int, Any] | None = None,
        raw_comments: Dict[int, str] | None = None,
        issue_errors: Dict[int, Exception] | None = None,
        dry_run: bool = False,
    ) -> None:
        self.repo = "oahcom/AiMemoryBrainArchitecture"
        self.dry_run = dry_run
        self.issues = issues
        self.pr_payload = pr_payload
        self.comments = comments or {}
        self.raw_comments = raw_comments or {}
        self.issue_errors = issue_errors or {}
        self.calls: List[tuple[List[str], Any]] = []

    def _run_with_transient_retry(self, cmd: List[str], *, input_text: str | None = None, **_kwargs: Any) -> str:
        self.calls.append((cmd, input_text))
        if cmd[:3] == ["gh", "pr", "view"]:
            return json.dumps(self.pr_payload)
        if cmd[:2] == ["gh", "api"] and "-X" not in cmd:
            endpoint = next((arg for arg in cmd[2:] if not arg.startswith("-")), "")
            if "/comments" in endpoint:
                issue_num = int(endpoint.split("/issues/")[1].split("/")[0])
                if issue_num in self.raw_comments:
                    return self.raw_comments[issue_num]
                return json.dumps(self.comments.get(issue_num, []))
            if "/issues/" in endpoint:
                issue_num = int(endpoint.split("/issues/")[1].split("/")[0])
                if issue_num in self.issue_errors:
                    raise self.issue_errors[issue_num]
                if issue_num not in self.issues:
                    raise RuntimeError("HTTP 404 Not Found")
                return json.dumps(self.issues[issue_num])
        return "{}"


class TestIssueBounceBack(unittest.TestCase):
    def test_extract_issue_numbers_from_text_parses_refs_related_and_table_only(self) -> None:
        body = textwrap.dedent("""
            ## Work item and traceability
            - Related issue(s): #3582, #3779
            - Related PR(s): #4021
            Refs #4038
            Fixes #4038, #4040
            Supersedes #3934

            | Related Issue | Issue AI-assisted work | Evidence |
            | --- | --- | --- |
            | #4055 | YES | evidence.md |
        """)
        nums = extract_issue_numbers_from_text(body, exclude_pr=4049)
        self.assertEqual(nums, [4038, 4040, 3582, 3779, 4055])
        self.assertNotIn(4021, nums)
        self.assertNotIn(3934, nums)

    def test_fetch_pr_linked_issues_merges_closing_refs_and_body(self) -> None:
        gh = FakeBounceGH(
            issues={},
            pr_payload={
                "closingIssuesReferences": [
                    {"number": 101, "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}},
                    {"number": 999, "repository": {"nameWithOwner": "other/repo"}},
                ],
                "title": "fix(owner-i): tighten lease (#3934)",
                "body": "Refs #3582\n- Related issue(s): #101, #3582",
            },
        )
        self.assertEqual(fetch_pr_linked_issues(gh, 3934), [101, 3582])

    def test_bounce_back_issue_reopens_closed_labels_and_is_idempotent(self) -> None:
        gh = FakeBounceGH(
            issues={
                3582: {"number": 3582, "state": "closed", "labels": [{"name": "owner-i"}]},
                4021: {"number": 4021, "state": "closed", "pull_request": {"url": "..."}, "labels": []},
            },
            pr_payload={"closingIssuesReferences": [], "title": "", "body": "Refs #3582, #4021"},
        )
        summary = bounce_back_linked_issues(gh, 3934, "cherry_pick_conflict_after_main_hotfix")
        self.assertEqual(summary["reopened"], [3582])
        self.assertEqual(summary["bounced"], [3582])
        self.assertEqual(summary["skipped"], [{"issue": 4021, "status": "not_found"}])
        patch_calls = [c for c in gh.calls if "-X" in c[0] and "PATCH" in c[0]]
        self.assertEqual(len(patch_calls), 1)
        self.assertEqual(json.loads(patch_calls[0][1]), {"state": "open", "state_reason": "reopened"})
        label_calls = [c for c in gh.calls if "/labels" in " ".join(c[0])]
        self.assertEqual(json.loads(label_calls[0][1]), {"labels": [ISSUE_BOUNCE_BACK_LABEL]})
        comment_calls = [c for c in gh.calls if "/comments" in " ".join(c[0]) and "POST" in c[0]]
        self.assertEqual(len(comment_calls), 1)
        posted_body = json.loads(comment_calls[0][1])["body"]
        self.assertIn("PR #3934", posted_body)
        self.assertIn("cherry_pick_conflict_after_main_hotfix", posted_body)

        # Second call with same reason is idempotent
        gh.issues[3582]["state"] = "open"
        gh.issues[3582]["labels"].append({"name": ISSUE_BOUNCE_BACK_LABEL})
        gh.comments[3582] = [{"body": posted_body}]
        status = bounce_back_issue(gh, 3582, pr_number=3934, reason="cherry_pick_conflict_after_main_hotfix")
        self.assertEqual(status, "already_bounced")

    def test_bounce_back_issue_paginates_over_100_comments_and_skips_duplicate(self) -> None:
        reason = "owner_reject_p1_defect"
        marker = _bounce_back_marker(3934, reason)
        page1 = [{"body": f"comment {i}"} for i in range(100)]
        page2 = [{"body": "follow-up"}, {"body": f"Previous bounce-back\n\n{marker}"}]

        # Case 1: --paginate --slurp nested 2D JSON array (marker on page 2, >100 comments)
        gh_slurp = FakeBounceGH(
            issues={3582: {"number": 3582, "state": "open", "labels": [{"name": ISSUE_BOUNCE_BACK_LABEL}]}},
            pr_payload={},
            comments={3582: [page1, page2]},
        )
        status = bounce_back_issue(gh_slurp, 3582, pr_number=3934, reason=reason)
        self.assertEqual(status, "already_bounced")
        get_comment_calls = [c[0] for c in gh_slurp.calls if "/comments" in " ".join(c[0]) and "-X" not in c[0]]
        self.assertEqual(len(get_comment_calls), 1)
        self.assertIn("--paginate", get_comment_calls[0])
        self.assertIn("--slurp", get_comment_calls[0])
        post_comment_calls = [c for c in gh_slurp.calls if "/comments" in " ".join(c[0]) and "POST" in c[0]]
        self.assertEqual(post_comment_calls, [])

        # Case 2: concatenated multi-page JSON arrays without --slurp wrapping
        concat_raw = json.dumps(page1) + "\n" + json.dumps(page2)
        self.assertEqual(len(_parse_paginated_comments(concat_raw)), 102)
        gh_concat = FakeBounceGH(
            issues={3582: {"number": 3582, "state": "open", "labels": [{"name": ISSUE_BOUNCE_BACK_LABEL}]}},
            pr_payload={},
            raw_comments={3582: concat_raw},
        )
        status_concat = bounce_back_issue(gh_concat, 3582, pr_number=3934, reason=reason)
        self.assertEqual(status_concat, "already_bounced")
        post_concat_calls = [c for c in gh_concat.calls if "/comments" in " ".join(c[0]) and "POST" in c[0]]
        self.assertEqual(post_concat_calls, [])

    def test_bounce_back_linked_issues_degrades_on_single_issue_api_error(self) -> None:
        gh = FakeBounceGH(
            issues={
                3583: {"number": 3583, "state": "open", "labels": []},
            },
            pr_payload={"closingIssuesReferences": [], "title": "", "body": "Refs #3582, #3583"},
            issue_errors={3582: RuntimeError("HTTP 500 Internal Server Error")},
        )
        summary = bounce_back_linked_issues(gh, 3934, "ci_replay_failed")
        self.assertEqual(summary["bounced"], [3583])
        self.assertEqual(len(summary["failed"]), 1)
        self.assertEqual(summary["failed"][0]["issue"], 3582)
        self.assertEqual(summary["failed"][0]["pr_number"], 3934)
        self.assertIn("HTTP 500", summary["failed"][0]["error"])

    def test_bounce_back_dry_run_performs_zero_write_operations(self) -> None:
        gh = FakeBounceGH(
            issues={3582: {"number": 3582, "state": "closed", "labels": []}},
            pr_payload={"closingIssuesReferences": [], "title": "", "body": "Refs #3582"},
            dry_run=True,
        )
        self.assertEqual(
            bounce_back_issue(gh, 3582, pr_number=3934, reason="dry_run_check"),
            "dry_run",
        )
        summary = bounce_back_linked_issues(gh, 3934, "dry_run_check")
        self.assertEqual(
            summary,
            {"bounced": [], "reopened": [], "already_bounced": [], "skipped": [], "failed": []},
        )
        self.assertEqual(gh.calls, [])

    def test_eject_pr_and_owner_rejection_both_trigger_issue_bounce_back(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        with mock.patch("scripts.ci.release_train_github.subprocess.run"), \
             mock.patch.object(gh, "_run", return_value=""), \
             mock.patch("scripts.ci.release_train_issue_close.bounce_back_linked_issues") as bounce_mock:
            gh.eject_pr(3934, "Failed Phase 0 replay", is_integrated=True)
        bounce_mock.assert_called_once_with(gh, 3934, "Failed Phase 0 replay")

        fake_gh = mock.MagicMock()
        fake_gh.dry_run = False
        with mock.patch("scripts.ci.release_train_issue_close.bounce_back_linked_issues") as bounce_mock2:
            notified, errors = notify_rejected_integrated_prs(
                fake_gh,
                [4021],
                metadata_by_pr={4021: {"owner_id": "I", "summary": "P1 defect", "session_id": "s1"}},
                today_branch="release/2026-12-12",
            )
        self.assertEqual(notified, [4021])
        self.assertEqual(errors, [])
        bounce_mock2.assert_called_once_with(fake_gh, 4021, "Owner I REJECT on release/2026-12-12: P1 defect")


if __name__ == "__main__":
    unittest.main()
