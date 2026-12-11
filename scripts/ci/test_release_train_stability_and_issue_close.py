"""Regression tests for release-train stability fixes, exit=2 guard, and Phase 2 issue auto-close."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
import release_train as rt
from gh_transient_retry import RateLimitExceededError
from release_train_git_utils import _replay_one_commit, replay_verified_commits
from release_train_github import GitHubCLI
from release_train_phase2 import (
    _merge_main_into_today_branch,
    close_issue_if_open,
    fetch_pr_closing_issues,
    run_phase2_promotion,
)
from release_train_promotion_isolation import CIQueueTimeoutError
from release_train_selection import CST
from release_train_selection_replay import _top_up_replayed_slots


def _git(cwd: Path, *args: str, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        env=env,
    )


def _git_ok(cwd: Path, *args: str, env: Optional[Dict[str, str]] = None) -> str:
    proc = _git(cwd, *args, env=env)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


class TestMainExit2StormGuard(unittest.TestCase):
    """Verify release_train.main exits with code 2 on CIQueueTimeoutError and RateLimitExceededError."""

    def test_main_exits_2_with_json_on_ci_queue_timeout(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
            mock.patch.object(
                rt, "run_release_train",
                side_effect=CIQueueTimeoutError("CI checks remained queued past 2700s"),
            ),
            redirect_stdout(buf),
        ):
            rc = rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture"])
        self.assertEqual(rc, rt.BLOCKED_EXIT_CODE)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["status"], "blocked")
        self.assertTrue(payload["blocked"])
        self.assertFalse(payload["promoted"])
        self.assertEqual(payload["error_type"], "CIQueueTimeoutError")
        self.assertIn("2700s", payload["blocking_reason"])

    def test_main_exits_2_with_json_on_rate_limit_preflight(self) -> None:
        buf = io.StringIO()
        err = RateLimitExceededError(
            "core rate limit exhausted",
            resource="core",
            remaining=0,
            reset_epoch=1800000000,
            wait_seconds=900.0,
            max_wait_seconds=60.0,
            is_secondary=False,
        )
        with (
            mock.patch.object(rt, "check_github_rate_limit_budget", side_effect=err),
            redirect_stdout(buf),
        ):
            rc = rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture"])
        self.assertEqual(rc, rt.BLOCKED_EXIT_CODE)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["error_type"], "RateLimitExceededError")
        self.assertEqual(payload["resource"], "core")
        self.assertEqual(payload["remaining"], 0)
        self.assertEqual(payload["reset_epoch"], 1800000000)
        self.assertTrue(payload["blocked"])

    def test_main_exits_2_with_json_on_rate_limit_during_run(self) -> None:
        buf = io.StringIO()
        err = RateLimitExceededError(
            "secondary rate limit triggered",
            resource="graphql",
            remaining=10,
            reset_epoch=1800000123,
            wait_seconds=120.0,
            max_wait_seconds=60.0,
            is_secondary=True,
        )
        with (
            mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
            mock.patch.object(rt, "run_release_train", side_effect=err),
            redirect_stdout(buf),
        ):
            rc = rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture"])
        self.assertEqual(rc, rt.BLOCKED_EXIT_CODE)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["error_type"], "RateLimitExceededError")
        self.assertTrue(payload["is_secondary"])
        self.assertEqual(payload["resource"], "graphql")


class TestGitHubCLIIssueCloseHelpers(unittest.TestCase):
    """Verify GitHubCLI closingIssuesReferences lookup and idempotent close with transient retry."""

    def test_get_pr_closing_issues_filters_cross_repo_and_dedups(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        raw = json.dumps({
            "closingIssuesReferences": [
                {"number": 101, "repository": {"name": "AiMemoryBrainArchitecture", "owner": {"login": "oahcom"}}},
                {"number": 101, "repository": {"name": "AiMemoryBrainArchitecture", "owner": {"login": "oahcom"}}},
                {"number": 999, "repository": {"name": "other-repo", "owner": {"login": "oahcom"}}},
                {"number": 202},
            ]
        })
        with mock.patch.object(gh, "_run_with_transient_retry", return_value=raw) as retry_mock:
            issues = fetch_pr_closing_issues(gh, 42)
        self.assertEqual(issues, [101, 202])
        retry_mock.assert_called_once()

    def test_close_issue_if_open_idempotent_and_uses_transient_retry(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        calls: List[List[str]] = []

        def fake_retry(args: Any, **kwargs: Any) -> str:
            calls.append(list(args))
            if args[-1].endswith("/issues/101"):
                return json.dumps({"state": "open"})
            if args[-1].endswith("/issues/102"):
                return json.dumps({"state": "closed"})
            if args[-1].endswith("/issues/103"):
                return json.dumps({"state": "open", "pull_request": {"url": "https://api.github.com/..."}})
            return "{}"

        with mock.patch.object(gh, "_run_with_transient_retry", side_effect=fake_retry):
            self.assertEqual(close_issue_if_open(gh, 101, comment="closed in main"), "closed")
            self.assertEqual(close_issue_if_open(gh, 102, comment="closed in main"), "already_closed")
            self.assertEqual(close_issue_if_open(gh, 103, comment="closed in main"), "not_found")

        # Only issue 101 triggered comment POST + state PATCH
        post_calls = [c for c in calls if "POST" in c]
        patch_calls = [c for c in calls if "PATCH" in c]
        self.assertEqual(len(post_calls), 1)
        self.assertIn("issues/101/comments", post_calls[0][-3])
        self.assertEqual(len(patch_calls), 1)
        self.assertIn("issues/101", patch_calls[0][-3])

    def test_close_issue_if_open_dry_run_makes_zero_calls(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=True)
        with mock.patch.object(gh, "_run_with_transient_retry") as retry_mock:
            self.assertEqual(close_issue_if_open(gh, 101, comment="test"), "dry_run")
        retry_mock.assert_not_called()


class _Phase2FakeGH:
    def __init__(
        self,
        cwd: Path,
        *,
        pr_closing_map: Optional[Dict[int, List[int]]] = None,
        issue_states: Optional[Dict[int, str]] = None,
        fail_issues: Optional[set[int]] = None,
    ) -> None:
        self.cwd = cwd
        self.repo = "oahcom/AiMemoryBrainArchitecture"
        self.pr_closing_map = dict(pr_closing_map or {})
        self.issue_states = dict(issue_states or {})
        self.fail_issues = set(fail_issues or set())
        self.closed_comments: Dict[int, List[str]] = {}
        self.protections: List[tuple[str, bool]] = []

    def _git_remote(self, args: Any, *, cwd: Any = None, timeout: int = 180) -> str:
        proc = subprocess.run(["git", *args], cwd=cwd or self.cwd, text=True, capture_output=True, timeout=timeout)
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def _run(self, args: Any, *, cwd: Any = None, **kwargs: Any) -> str:
        proc = subprocess.run(args, cwd=cwd or self.cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    @contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False, allow_merge_commit: bool = False):
        yield

    def ensure_branch(self, branch: str, sha: str) -> None:
        check = subprocess.run(["git", "ls-remote", "--heads", "origin", branch], cwd=self.cwd, text=True, capture_output=True)
        if not check.stdout.strip():
            self._git_remote(["push", "origin", f"{sha}:refs/heads/{branch}"])

    def reconcile_integration_release_protection(self, branch: str, checks: Any, *, locked: bool = False) -> None:
        self.protections.append((branch, locked))

    def create_github_release(self, tag: str, sha: str, notes: str) -> str:
        return tag

    def get_pr_closing_issues(self, pr_number: int) -> List[int]:
        return list(self.pr_closing_map.get(pr_number, []))

    def close_issue_if_open(self, issue_number: int, *, comment: str) -> str:
        if issue_number in self.fail_issues:
            raise RuntimeError(f"502 Bad Gateway closing issue #{issue_number}")
        state = self.issue_states.get(issue_number, "open")
        if state != "open":
            return "already_closed"
        self.issue_states[issue_number] = "closed"
        self.closed_comments.setdefault(issue_number, []).append(comment)
        return "closed"


class TestPhase2IssueCloseAndConvergenceFixes(unittest.TestCase):
    """Verify Phase 2 issue auto-close, convergence conflict handling, and explicit git identity."""

    def _setup_repo(self, root: Path) -> tuple[Path, str, str]:
        bare = root / "origin.git"
        work = root / "work"
        subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
        _git_ok(work, "config", "user.name", "Tester")
        _git_ok(work, "config", "user.email", "tester@example.invalid")
        (work / "shared.txt").write_text("base\n", encoding="utf-8")
        _git_ok(work, "add", ".")
        _git_ok(work, "commit", "-m", "base")
        base_sha = _git_ok(work, "rev-parse", "HEAD")
        _git_ok(work, "remote", "add", "origin", str(bare))
        _git_ok(work, "push", "origin", "main")
        today = "release/2026-12-12"
        _git_ok(work, "branch", today)
        _git_ok(work, "push", "origin", today)
        return work, base_sha, today

    def test_phase2_closes_linked_issues_idempotently_with_sha_and_tag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p2-issue-close-") as tmp:
            root = Path(tmp)
            work, base_sha, today = self._setup_repo(root)
            (work / "feat.txt").write_text("ok\n", encoding="utf-8")
            _git_ok(work, "add", ".")
            _git_ok(work, "commit", "-m", "feat: ship (#101)")
            target_sha = _git_ok(work, "rev-parse", "HEAD")

            gh = _Phase2FakeGH(
                work,
                pr_closing_map={101: [500, 501], 102: [500, 502]},
                issue_states={500: "open", 501: "open", 502: "closed"},
            )
            tx: Dict[str, Any] = {
                "repo": gh.repo, "today_branch": today, "next_branch": "release/2026-12-13",
                "tag_base": "v2026.12.12", "main_before": base_sha, "target_sha": target_sha,
                "accepted": [101, 102], "release_notes": "notes", "completed_stages": [],
            }
            checkpoints: List[Dict[str, Any]] = []
            tag = run_phase2_promotion(
                gh, str(work), tx, root / "lock", ["pytest"],
                lambda _p, data: checkpoints.append(dict(data)),
                lambda _p: None,
                now=datetime(2026, 12, 12, 22, 0, tzinfo=CST),
            )
            self.assertEqual(tag, "v2026.12.12")
            self.assertEqual(tx["issue_close_summary"]["closed"], [500, 501])
            self.assertEqual(tx["issue_close_summary"]["already_closed"], [502])
            self.assertEqual(tx["issue_close_summary"]["failed"], [])
            # Issue 500 was closed exactly once with both PR #101 & #102, target_sha, and tag
            self.assertEqual(len(gh.closed_comments[500]), 1)
            body500 = gh.closed_comments[500][0]
            self.assertIn("#101, #102", body500)
            self.assertIn(target_sha, body500)
            self.assertIn("v2026.12.12", body500)
            self.assertNotIn(502, gh.closed_comments)
            self.assertIn("issues_closed", tx["completed_stages"])

    def test_phase2_issue_close_failure_logs_warning_and_does_not_block(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p2-issue-fail-") as tmp:
            root = Path(tmp)
            work, base_sha, today = self._setup_repo(root)
            (work / "feat.txt").write_text("ok\n", encoding="utf-8")
            _git_ok(work, "add", ".")
            _git_ok(work, "commit", "-m", "feat: ship (#201)")
            target_sha = _git_ok(work, "rev-parse", "HEAD")

            gh = _Phase2FakeGH(
                work,
                pr_closing_map={201: [601, 602]},
                issue_states={601: "open", 602: "open"},
                fail_issues={601},
            )
            tx: Dict[str, Any] = {
                "repo": gh.repo, "today_branch": today, "next_branch": "release/2026-12-13",
                "tag_base": "v2026.12.12", "main_before": base_sha, "target_sha": target_sha,
                "accepted": [201], "release_notes": "notes", "completed_stages": [],
            }
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                tag = run_phase2_promotion(
                    gh, str(work), tx, root / "lock", ["pytest"],
                    lambda _p, _d: None,
                    lambda _p: None,
                    now=datetime(2026, 12, 12, 22, 0, tzinfo=CST),
                )
            self.assertEqual(tag, "v2026.12.12")
            self.assertEqual(tx["issue_close_summary"]["closed"], [602])
            self.assertEqual(len(tx["issue_close_summary"]["failed"]), 1)
            self.assertEqual(tx["issue_close_summary"]["failed"][0]["issue"], 601)
            self.assertIn("WARNING: failed to close linked issue #601", err_buf.getvalue())
            # Main push still succeeded
            self.assertEqual(_git_ok(work, "ls-remote", "origin", "refs/heads/main").split()[0], target_sha)

    def test_phase2_merge_conflict_records_today_branch_converged_false_and_skips_today_synced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p2-merge-conflict-") as tmp:
            root = Path(tmp)
            work, base_sha, today = self._setup_repo(root)
            # Diverge today_branch and main on the exact same line of shared.txt
            _git_ok(work, "checkout", today)
            (work / "shared.txt").write_text("release version\n", encoding="utf-8")
            _git_ok(work, "commit", "-am", "release change")
            _git_ok(work, "push", "origin", today)

            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main version\n", encoding="utf-8")
            _git_ok(work, "commit", "-am", "main change")
            target_sha = _git_ok(work, "rev-parse", "HEAD")

            gh = _Phase2FakeGH(work)
            tx: Dict[str, Any] = {
                "repo": gh.repo, "today_branch": today, "next_branch": "release/2026-12-13",
                "tag_base": "v2026.12.12", "main_before": base_sha, "target_sha": target_sha,
                "accepted": [], "release_notes": "notes", "completed_stages": [],
                "partial_batch": True,
            }
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                tag = run_phase2_promotion(
                    gh, str(work), tx, root / "lock", ["pytest"],
                    lambda _p, _d: None,
                    lambda _p: None,
                    now=datetime(2026, 12, 12, 22, 0, tzinfo=CST),
                )
            self.assertEqual(tag, "v2026.12.12")
            self.assertFalse(tx["today_branch_converged"])
            self.assertNotIn("today_synced", tx["completed_stages"])
            self.assertIn("today_branch_converged=False", err_buf.getvalue())

    def test_merge_main_into_today_branch_passes_explicit_git_identity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p2-git-id-") as tmp:
            root = Path(tmp)
            work, base_sha, today = self._setup_repo(root)
            _git_ok(work, "checkout", today)
            (work / "r.txt").write_text("r\n", encoding="utf-8")
            _git_ok(work, "add", ".")
            _git_ok(work, "commit", "-m", "release file")
            today_sha = _git_ok(work, "rev-parse", "HEAD")
            _git_ok(work, "push", "origin", today)

            _git_ok(work, "checkout", "main")
            (work / "m.txt").write_text("m\n", encoding="utf-8")
            _git_ok(work, "add", ".")
            _git_ok(work, "commit", "-m", "main file")
            main_sha = _git_ok(work, "rev-parse", "HEAD")
            _git_ok(work, "push", "origin", "main")

            # Remove local repo user.name / user.email and isolate global git config
            _git_ok(work, "config", "--unset", "user.name")
            _git_ok(work, "config", "--unset", "user.email")
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            clean_env["HOME"] = str(root / "empty-home")
            clean_env["GIT_CONFIG_GLOBAL"] = "/dev/null"
            clean_env["GIT_CONFIG_NOSYSTEM"] = "1"
            (root / "empty-home").mkdir()

            gh = _Phase2FakeGH(work)
            with mock.patch.dict(os.environ, clean_env, clear=True):
                ok = _merge_main_into_today_branch(gh, str(work), today, today_sha, main_sha)
            self.assertTrue(ok)
            merged_head = _git_ok(work, "ls-remote", "origin", f"refs/heads/{today}").split()[0]
            author = _git_ok(work, "show", "-s", "--format=%an <%ae>", merged_head)
            self.assertEqual(author, "aimba-release-train <release-train@aimba.local>")


class TestSelectionReplayAndGitUtilsFixes(unittest.TestCase):
    """Verify no double-accounting in _top_up_replayed_slots, incremental merge-tree, and empty cherry-pick skip."""

    def test_top_up_replayed_slots_isolate_unverified_no_double_accounting(self) -> None:
        ejected: List[Dict[str, Any]] = []
        replay_ejections: List[Dict[str, Any]] = []
        replayed: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}

        def fake_audit(shas: Any) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            return [], [
                {"pr_number": 888, "commit_sha": "a" * 40, "reason": "missing evidence"},
                {"pr_number": None, "commit_sha": "b" * 40, "reason": "unattributable commit"},
            ]

        res = _top_up_replayed_slots(
            None, "/tmp", ["0" * 40, "a" * 40, "b" * 40], set(), 1,
            replayed, replay_ejections,
            effective_max=2, convergence_ref="HEAD",
            run_audit_fn=fake_audit, run_git=lambda _a: None,
            batch_state=batch_state, isolate_unverified=True, ejected=ejected,
        )
        self.assertIsNone(res)
        # Before caller's `ejected.extend(replay_ejections)`:
        # PR #888 is ONLY in replay_ejections; unattributable (number=0) is ONLY in ejected
        self.assertEqual([e["number"] for e in replay_ejections], [888])
        self.assertEqual([e["number"] for e in ejected], [0])
        # Simulate caller's `ejected.extend(replay_ejections)`
        ejected.extend(replay_ejections)
        self.assertEqual([e["number"] for e in ejected].count(888), 1)
        self.assertTrue(batch_state["partial_batch"])
        self.assertTrue(batch_state["has_isolated_commits"])

    def test_replay_verified_commits_incremental_merge_tree_when_base_conflicts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="git-utils-inc-mt-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git_ok(repo, "init", "-b", "main")
            _git_ok(repo, "config", "user.name", "Tester")
            _git_ok(repo, "config", "user.email", "tester@example.invalid")
            (repo / "preexisting.txt").write_text("v0\n", encoding="utf-8")
            (repo / "shared.txt").write_text("s0\n", encoding="utf-8")
            _git_ok(repo, "add", ".")
            _git_ok(repo, "commit", "-m", "base")
            base_sha = _git_ok(repo, "rev-parse", "HEAD")

            # Create pre-existing conflict on main vs release on preexisting.txt
            (repo / "preexisting.txt").write_text("main-v1\n", encoding="utf-8")
            _git_ok(repo, "commit", "-am", "main hotfix on preexisting")
            main_sha = _git_ok(repo, "rev-parse", "HEAD")

            _git_ok(repo, "checkout", "-b", "release/2026-12-12", base_sha)
            (repo / "preexisting.txt").write_text("release-v1\n", encoding="utf-8")
            _git_ok(repo, "commit", "-am", "release preexisting")
            # C1 touches shared.txt -> s1, followed by C2 shared.txt -> s2 (not in batch), so C1 causes NEW conflict
            (repo / "shared.txt").write_text("s1\n", encoding="utf-8")
            _git_ok(repo, "commit", "-am", "PR #901")
            c1 = _git_ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("s2\n", encoding="utf-8")
            _git_ok(repo, "commit", "-am", "PR #901 follow-up")
            # C3 touches clean.txt -> no new conflict
            (repo / "clean.txt").write_text("clean\n", encoding="utf-8")
            _git_ok(repo, "add", ".")
            _git_ok(repo, "commit", "-m", "PR #902")
            c3 = _git_ok(repo, "rev-parse", "HEAD")
            release_sha = c3

            _git_ok(repo, "checkout", "-b", "release-staging/2026-12-12", main_sha)
            replayed, ejected = replay_verified_commits(
                [
                    {"commit": {"sha": c1}, "pr_number": 901},
                    {"commit": {"sha": c3}, "pr_number": 902},
                ],
                lambda args: _git(repo, *args),
                convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed], [902])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 901)
            self.assertIn("shared.txt", ejected[0]["reason"])
            self.assertNotIn("preexisting.txt", ejected[0]["reason"])

    def test_replay_one_commit_skips_empty_cherry_pick(self) -> None:
        with tempfile.TemporaryDirectory(prefix="git-utils-empty-cp-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _git_ok(repo, "init", "-b", "main")
            _git_ok(repo, "config", "user.name", "Tester")
            _git_ok(repo, "config", "user.email", "tester@example.invalid")
            (repo / "a.txt").write_text("v0\n", encoding="utf-8")
            _git_ok(repo, "add", ".")
            _git_ok(repo, "commit", "-m", "base")
            base_sha = _git_ok(repo, "rev-parse", "HEAD")

            # Apply identical change on main
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            _git_ok(repo, "commit", "-am", "main already has v1")
            main_sha = _git_ok(repo, "rev-parse", "HEAD")

            # Branch from base_sha with the exact same change
            _git_ok(repo, "checkout", "-b", "release/2026-12-12", base_sha)
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            _git_ok(repo, "commit", "-am", "PR #950 duplicate change")
            dup_sha = _git_ok(repo, "rev-parse", "HEAD")

            _git_ok(repo, "checkout", "-b", "release-staging/2026-12-12", main_sha)
            ok, err = _replay_one_commit(
                {"commit": {"sha": dup_sha}, "pr_number": 950},
                lambda args: _git(repo, *args),
            )
            self.assertTrue(ok)
            self.assertIsNone(err)
            self.assertEqual(_git_ok(repo, "status", "--porcelain"), "")


class TestReleaseApprovalBlockStartFailClosed(unittest.TestCase):
    """Verify block_start falls back to 0 (Fail-Closed) when block_matches is empty."""

    def test_parse_owner_approval_block_start_fallback_zero_fails_closed(self) -> None:
        sha = "a" * 40
        sid = "11111111-1111-4111-8111-111111111111"
        body = (
            "Q1-Q11 answers present here\n\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified scripts/ci/release_approval.py invariant cleanly.\n"
        )
        seen_prefix: List[str] = []

        def spy_validate(prefix: str, **kwargs: Any) -> tuple[bool, str]:
            seen_prefix.append(prefix)
            return False, "missing eleven questions"

        # Simulate mask_inline_backticks_preserving_offsets returning text with no APPROVAL_BLOCK_RE match
        with (
            mock.patch.object(ra, "mask_inline_backticks_preserving_offsets", return_value="no header here"),
            mock.patch.object(ra, "validate_eleven_questions_reply", side_effect=spy_validate),
        ):
            ap, reason = ra.parse_owner_approval(
                body,
                expected_owner="B",
                expected_sha=sha,
                expected_session_id=sid,
                require_expected_session_id=True,
                require_eleven_questions=True,
            )
        self.assertIsNone(ap)
        self.assertEqual(seen_prefix, [""])
        self.assertIn("missing eleven questions", reason)


if __name__ == "__main__":
    unittest.main()
