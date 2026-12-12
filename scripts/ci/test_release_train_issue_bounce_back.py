"""Unit tests for PR + original Issue dual bounce-back on release-train ejection."""
from __future__ import annotations

import json
import textwrap
import unittest
from typing import Any, Dict, List
from unittest import mock

from scripts.ci.release_train_github import GitHubCLI
from scripts.ci.release_train_issue_close import (
    ISSUE_BOUNCE_BACK_LABEL,
    bounce_back_issue,
    bounce_back_linked_issues,
    extract_issue_numbers_from_text,
    fetch_pr_linked_issues,
)
from scripts.ci.release_train_owner_rejection import notify_rejected_integrated_prs


class FakeBounceGH:
    def __init__(self, *, issues: Dict[int, Dict[str, Any]], pr_payload: Dict[str, Any], comments: Dict[int, List[Dict[str, Any]]] | None = None) -> None:
        self.repo = "oahcom/AiMemoryBrainArchitecture"
        self.dry_run = False
        self.issues = issues
        self.pr_payload = pr_payload
        self.comments = comments or {}
        self.calls: List[tuple[List[str], Any]] = []

    def _run_with_transient_retry(self, cmd: List[str], *, input_text: str | None = None, **_kwargs: Any) -> str:
        self.calls.append((cmd, input_text))
        if cmd[:3] == ["gh", "pr", "view"]:
            return json.dumps(self.pr_payload)
        if cmd[:2] == ["gh", "api"] and "-X" not in cmd:
            endpoint = cmd[2]
            if endpoint.endswith("/comments?per_page=100"):
                issue_num = int(endpoint.split("/issues/")[1].split("/")[0])
                return json.dumps(self.comments.get(issue_num, []))
            if "/issues/" in endpoint:
                issue_num = int(endpoint.split("/issues/")[1].split("/")[0])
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
