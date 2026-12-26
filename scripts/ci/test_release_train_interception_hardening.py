"""Unit tests for owner_reject, blocking-label, and CHANGES_REQUESTED interception hardening."""
from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any, Dict, List, Mapping

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci import release_train_selection as sel
from scripts.ci.release_train_integration import audit_integrated_commits
from scripts.ci.owner_rejection import notify_rejected_integrated_prs


class _StubRejectGh:
    def __init__(self, *, fail_label: bool = False) -> None:
        self.fail_label = fail_label
        self.labeled: List[tuple[int, str]] = []
        self.commented: List[tuple[int, str]] = []

    def add_pr_label(self, pr_number: int, label: str) -> None:
        if self.fail_label:
            raise RuntimeError("GitHub label API 503")
        self.labeled.append((pr_number, label))

    def comment_pr(self, pr_number: int, body: str) -> None:
        self.commented.append((pr_number, body))


class InterceptionHardeningTests(unittest.TestCase):
    def test_notify_rejected_integrated_prs_records_label_error_and_logs_owner_reject(self) -> None:
        gh = _StubRejectGh(fail_label=True)
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            notified, errors = notify_rejected_integrated_prs(
                gh,
                [101],
                metadata_by_pr={
                    101: {
                        "owner_id": "gemini",
                        "summary": "defect in PR #101",
                        "session_id": "sess-101",
                        "release_sha": "a" * 40,
                    }
                },
                today_branch="release/2026-12-14",
            )
        self.assertEqual(notified, [101])
        self.assertEqual(len(gh.commented), 1)
        self.assertTrue(
            any(e.get("pr_number") == 101 and "label_release_ejected_failed" in str(e.get("error")) for e in errors),
            f"expected label failure in errors, got: {errors!r}",
        )
        stderr_text = err_buf.getvalue()
        self.assertIn("OWNER_REJECT", stderr_text)
        self.assertIn("release-ejected", stderr_text)

    def test_audit_integrated_commits_skips_owner_reject_isolation_comment_and_owner_reject_labels(self) -> None:
        sha1 = "1" * 40
        sha2 = "2" * 40
        sha3 = "3" * 40
        sha4 = "4" * 40
        commits = [
            {"sha": sha1, "commit": {"message": "feat: one (#101)"}},
            {"sha": sha2, "commit": {"message": "feat: two (#102)"}},
            {"sha": sha3, "commit": {"message": "feat: three (#103)"}},
            {"sha": sha4, "commit": {"message": "feat: four (#104)"}},
        ]

        def _meta(num: int) -> Dict[str, Any]:
            base: Dict[str, Any] = {
                "number": num,
                "state": "MERGED",
                "mergedAt": "2026-12-14T10:00:00Z",
                "baseRefName": "release/2026-12-14",
                "mergeCommit": {"oid": str(num - 100) * 40},
                "labels": [],
            }
            if num == 101:
                base["comments"] = [{"body": "<!-- aimba-owner-reject-isolation: pr=#101 owner=gemini -->\nrejected"}]
            elif num == 102:
                base["comments"] = {"nodes": [{"body": "<!-- aimba-owner-reject-isolation: pr=#102 owner=chatgpt -->"}]}
            elif num == 103:
                base["labels"] = [{"name": "owner-reject"}]
            elif num == 104:
                base["labels"] = [{"name": "owner-rejected"}]
            return base

        verify_calls: List[int] = []

        def _verify(meta: Mapping[str, Any]) -> tuple[bool, str]:
            verify_calls.append(int(meta["number"]))
            return True, "ok"

        verified, unverified = audit_integrated_commits(
            commits,
            _meta,
            _verify,
            integration_branch="release/2026-12-14",
        )
        self.assertEqual(verified, [])
        self.assertEqual(
            [record["reason"] for record in unverified],
            [
                "blocked_attestor:owner-reject-isolation",
                "blocked_attestor:owner-reject-isolation",
                "blocked_attestor:owner-reject",
                "blocked_attestor:owner-rejected",
            ],
        )
        self.assertEqual([record["commit"]["sha"] for record in unverified], [sha1, sha2, sha3, sha4])
        self.assertTrue(all(record.get("blocked_attestor") is True for record in unverified))
        self.assertEqual(verify_calls, [])

    def test_selection_blocking_labels_include_owner_reject_variants(self) -> None:
        self.assertIn("owner-reject", sel.BLOCKING_LABELS)
        self.assertIn("owner-rejected", sel.BLOCKING_LABELS)
        self.assertIn("release-ejected", sel.BLOCKING_LABELS)
        self.assertIn("needs-owner-triage", sel.BLOCKING_LABELS)

    def test_auto_merge_live_pr_state_blocks_changes_requested_and_requests_review_decision(self) -> None:
        fields = set(auto_merge._LIVE_PR_JSON_FIELDS.split(","))
        self.assertIn("reviewDecision", fields)

        head_sha = "a" * 40
        base_pr: Dict[str, Any] = {
            "number": 555,
            "state": "OPEN",
            "headRefOid": head_sha,
            "isCrossRepository": False,
            "isDraft": False,
            "baseRefName": "release/2026-12-14",
            "labels": [{"name": "ready-for-release"}],
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "createdAt": "2026-12-14T10:00:00Z",
            "reviewDecision": "CHANGES_REQUESTED",
        }
        err_changes = auto_merge._validate_live_pr_state(
            base_pr,
            expected_pr_number=555,
            expected_head_sha=head_sha,
            active_release_branch="release/2026-12-14",
        )
        self.assertIsNotNone(err_changes)
        self.assertIn("CHANGES_REQUESTED", str(err_changes))

        approved_pr = dict(base_pr, reviewDecision="APPROVED")
        self.assertIsNone(
            auto_merge._validate_live_pr_state(
                approved_pr,
                expected_pr_number=555,
                expected_head_sha=head_sha,
                active_release_branch="release/2026-12-14",
            )
        )

        blocked_pr = dict(approved_pr, mergeStateStatus="BLOCKED")
        err_blocked = auto_merge._validate_live_pr_state(
            blocked_pr,
            expected_pr_number=555,
            expected_head_sha=head_sha,
            active_release_branch="release/2026-12-14",
        )
        self.assertIsNotNone(err_blocked)
        self.assertIn("CLEAN", str(err_blocked))




    def test_owner_reject_isolation_comment_state_html_marker_and_code_stripping(self) -> None:
        from scripts.ci.release_train_common import owner_reject_isolation_comment_state

        # 1. Standard HTML marker -> True
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": [{"body": "<!-- aimba-owner-reject-isolation: pr=#123 owner=A -->\nrejected"}]}
            ),
            True,
        )
        # 2. Minimal HTML marker -> True
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": {"nodes": [{"body": "<!-- aimba-owner-reject-isolation -->"}]}}
            ),
            True,
        )
        # 3. Unclosed HTML marker -> True (Fail-Closed)
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": [{"body": "<!-- aimba-owner-reject-isolation: pr=#123"}]}
            ),
            True,
        )
        # 4. Inline backtick prose mention -> False (no false positive)
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": [{"body": "Audit: verified zero `aimba-owner-reject-isolation` marker; clearing stale triage."}]}
            ),
            False,
        )
        # 5. Fenced code block containing HTML marker -> False
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": [{"body": "Example:\n```html\n<!-- aimba-owner-reject-isolation: pr=#1 -->\n```"}]}
            ),
            False,
        )
        # 6. Malformed meta / comments / non-string body -> None (Fail-Closed)
        self.assertIsNone(owner_reject_isolation_comment_state("not-a-mapping"))
        self.assertIsNone(owner_reject_isolation_comment_state({"comments": "bad"}))
        self.assertIsNone(owner_reject_isolation_comment_state({"comments": [{"body": 123}]}))
        # 7. Inline-backticked HTML marker & CRLF fenced block -> False
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": [{"body": "Do not emit `<!-- aimba-owner-reject-isolation -->` in prose."}]}
            ),
            False,
        )
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": [{"body": "Example:\r\n```html\r\n<!-- aimba-owner-reject-isolation: pr=#1 -->\r\n```"}]}
            ),
            False,
        )
        # 8. Cross-comment isolation: unclosed fence/backtick in comment 1 cannot hide real marker in comment 2
        self.assertIs(
            owner_reject_isolation_comment_state(
                {"comments": [
                    {"body": "```\nunclosed fence with `unclosed backtick"},
                    {"body": "<!-- aimba-owner-reject-isolation: pr=#123 owner=A -->\nrejected"},
                ]}
            ),
            True,
        )



if __name__ == "__main__":
    unittest.main()
