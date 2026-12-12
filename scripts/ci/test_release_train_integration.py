"""Unit tests for daytime release integration branch helpers (#2802)."""
from __future__ import annotations

import unittest
from unittest import mock
from datetime import datetime, timezone
import io
import json
import subprocess
import tempfile
from pathlib import Path

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import (
    audit_integrated_commits,
    build_integration_protection_payload,
    diagnose_nonstandard_pr_bases,
    diagnose_superseded_integrations,
    extract_pr_numbers_from_commits,
    fetch_release_branch,
    initialize_staging_branch,
    replay_verified_commits,
    retarget_open_prs,
    should_keep_release_branch_locked,
    sync_release_branch_to_main,
)


class IntegrationProtectionTests(unittest.TestCase):
    def test_nonstandard_pr_bases_reject_invalid_calendar_release_dates(self) -> None:
        for branch in ("release/2026-02-30", "release/2026-99-99"):
            with self.subTest(branch=branch):
                report = diagnose_nonstandard_pr_bases([], branch)
                self.assertEqual(report["status"], "incomplete")
                self.assertIn("today_branch", report["invalid_open_prs"][0]["reason"])

        invalid_base = diagnose_nonstandard_pr_bases(
            [{"number": 42, "baseRefName": "release/2026-02-30", "issue_numbers": []}],
            "release/2026-12-06",
        )
        self.assertEqual(invalid_base["status"], "complete")
        self.assertEqual(invalid_base["diagnostics"][0]["pr_number"], 42)
        self.assertEqual(invalid_base["diagnostics"][0]["status"], "nonstandard-base")

    def test_protection_payload_has_all_required_guards(self) -> None:
        checks = ["check-a", "check-b", "check-c", "check-d", "check-e", "check-f"]
        payload = build_integration_protection_payload(checks)
        self.assertEqual(payload["required_status_checks"], {
            "strict": True,
            "checks": [{"context": name, "app_id": 15368} for name in checks],
        })
        self.assertTrue(payload["enforce_admins"])
        self.assertTrue(payload["required_linear_history"])
        self.assertFalse(payload["allow_force_pushes"])
        self.assertFalse(payload["allow_deletions"])
        self.assertFalse(payload["lock_branch"])
        self.assertTrue(build_integration_protection_payload(checks, locked=True)["lock_branch"])

    def test_empty_required_checks_rejected(self) -> None:
        with self.assertRaises(ValueError):
            build_integration_protection_payload([])

    def test_extract_pr_numbers_preserves_commit_order(self) -> None:
        self.assertEqual(
            extract_pr_numbers_from_commits([
                "fix one (#12)",
                "docs (#34) and cherry-pick (#35)",
                "no PR reference",
            ]),
            [12, 35],
        )

    def test_audit_integrated_commits_is_fail_closed_and_preserves_order(self) -> None:
        commits = [
            {"sha": "a" * 40, "subject": "first (#12)"},
            {"sha": "b" * 40, "subject": "second (#13)"},
            {"sha": "c" * 40, "subject": "unreferenced merge"},
        ]
        fetched = []

        def fetch(number):
            fetched.append(number)
            if number == 13:
                raise RuntimeError("PR unavailable")
            return {
                "number": number, "head": "head-sha",
                "state": "MERGED", "mergedAt": "2026-12-06T00:00:00Z",
                "baseRefName": "release/2026-12-06",
                "mergeCommit": {"oid": "a" * 40},
            }

        verified, unverified = audit_integrated_commits(
            commits, fetch, lambda meta: (meta["number"] == 12, "2/2 evidence missing"),
            integration_branch="release/2026-12-06",
        )
        self.assertEqual(fetched, [12, 13])
        self.assertEqual([item["pr_number"] for item in verified], [12])
        self.assertEqual([item["pr_number"] for item in unverified], [13, None])
        self.assertIn("PR unavailable", unverified[0]["reason"])

    def test_audit_rejects_commit_that_does_not_match_pr_squash_sha(self) -> None:
        commits = [{"sha": "a" * 40, "subject": "tampered content (#14)"}]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda _number: {
                "number": 14, "state": "MERGED",
                "mergedAt": "2026-12-06T00:00:00Z",
                "baseRefName": "release/2026-12-06",
                "mergeCommit": {"oid": "b" * 40},
            },
            lambda _meta: (True, "valid evidence"),
            integration_branch="release/2026-12-06",
        )
        self.assertEqual(verified, [])
        self.assertIn("does not match", unverified[0]["reason"])

    def test_should_keep_only_promoted_today_locked(self) -> None:
        past, today, nxt = "release/2026-12-04", "release/2026-12-05", "release/2026-12-06"
        self.assertFalse(should_keep_release_branch_locked(today, today_branch=today, next_branch=nxt))
        self.assertFalse(should_keep_release_branch_locked(
            today, today_branch=today, next_branch=nxt, promoted_today=True,
        ))
        self.assertFalse(should_keep_release_branch_locked(
            nxt, today_branch=today, next_branch=nxt, promoted_today=True,
        ))
        self.assertTrue(should_keep_release_branch_locked(
            past, today_branch=today, next_branch=nxt, promoted_today=True,
        ))

    def test_retarget_open_prs_updates_each_open_pr(self) -> None:
        class FakeGitHub:
            def __init__(self):
                self.updated = []

            def list_open_prs_by_base(self, base):
                self.base = base
                return [{"number": 10}, {"number": 11}]

            def retarget_pr_base(self, number, new_base):
                self.updated.append((number, new_base))

        gh = FakeGitHub()
        self.assertEqual(retarget_open_prs(gh, "release/old", "release/new"), [10, 11])
        self.assertEqual(gh.base, "release/old")
        self.assertEqual(gh.updated, [(10, "release/new"), (11, "release/new")])

    def test_retarget_same_base_is_noop(self) -> None:
        class FakeGitHub:
            def list_open_prs_by_base(self, _base):
                raise AssertionError("same-base retarget must not list PRs")

        self.assertEqual(retarget_open_prs(FakeGitHub(), "main", "main"), [])

    def test_sync_release_branch_fast_forwards_strict_ancestor(self) -> None:
        class FakeGitHub:
            def __init__(self):
                self.fast_forward_calls = []

            def get_branch_sha(self, branch):
                self.target_branch = branch
                return "main-sha"

            def compare_branches(self, base, head):
                self.compare_args = (base, head)
                return {
                    "status": "ahead",
                    "ahead_by": 3,
                    "behind_by": 0,
                    "commits": [{"sha": "truncated-page-sha"}],
                }

            def fast_forward_branch(self, branch, sha):
                self.fast_forward_calls.append((branch, sha))

        gh = FakeGitHub()
        result = sync_release_branch_to_main(
            gh, "release/2026-12-05", locked=False, base_branch="main",
        )
        self.assertEqual(gh.target_branch, "main")
        self.assertEqual(gh.compare_args, ("release/2026-12-05", "main-sha"))
        self.assertEqual(gh.fast_forward_calls, [("release/2026-12-05", "main-sha")])
        self.assertEqual(result["status"], "fast_forwarded")

    def test_sync_release_branch_rejects_boolean_comparison_counts(self) -> None:
        class FakeGitHub:
            def __init__(self, ahead_by, behind_by):
                self.ahead_by = ahead_by
                self.behind_by = behind_by
                self.fast_forward_calls = []

            def get_branch_sha(self, _branch):
                return "main-sha"

            def compare_branches(self, _branch, _target_sha):
                return {
                    "status": "ahead",
                    "ahead_by": self.ahead_by,
                    "behind_by": self.behind_by,
                }

            def fast_forward_branch(self, *args):
                self.fast_forward_calls.append(args)

        for ahead_by, behind_by in ((True, 0), (3, True)):
            with self.subTest(ahead_by=ahead_by, behind_by=behind_by):
                gh = FakeGitHub(ahead_by, behind_by)
                with self.assertRaises(RuntimeError):
                    sync_release_branch_to_main(gh, "release/2026-12-05")
                self.assertEqual(gh.fast_forward_calls, [])

    def test_sync_release_branch_fast_forwards_to_exact_branch_sha_not_comparison_page(self) -> None:
        class FakeGitHub:
            def __init__(self, commits):
                self.commits = commits
                self.fast_forward_calls = []
                self.compare_args = None

            def get_branch_sha(self, branch):
                self.asserted_branch = branch
                return "authoritative-main-sha"

            def compare_branches(self, branch, target_sha):
                self.compare_args = (branch, target_sha)
                return {
                    "status": "ahead",
                    "ahead_by": 2,
                    "behind_by": 0,
                    "commits": self.commits,
                }

            def fast_forward_branch(self, branch, sha):
                self.fast_forward_calls.append((branch, sha))

        for commits in ([], [{"sha": "different-page-sha"}]):
            with self.subTest(commits=commits):
                gh = FakeGitHub(commits)
                sync_release_branch_to_main(gh, "release/2026-12-05")
                self.assertEqual(gh.asserted_branch, "main")
                self.assertEqual(
                    gh.compare_args,
                    ("release/2026-12-05", "authoritative-main-sha"),
                )
                self.assertEqual(
                    gh.fast_forward_calls,
                    [("release/2026-12-05", "authoritative-main-sha")],
                )

    def test_sync_release_branch_noops_when_identical_or_behind(self) -> None:
        class FakeGitHub:
            def __init__(self, comparison):
                self.comparison = comparison
                self.fast_forward_calls = []

            def get_branch_sha(self, _branch):
                return "main-sha"

            def compare_branches(self, _base, _head):
                return self.comparison

            def fast_forward_branch(self, *args):
                self.fast_forward_calls.append(args)

        for comparison, expected_status in (
            ({"status": "identical", "ahead_by": 0, "behind_by": 0}, "up_to_date"),
            ({"status": "behind", "ahead_by": 0, "behind_by": 2}, "ahead_of_main"),
        ):
            with self.subTest(status=comparison["status"]):
                gh = FakeGitHub(comparison)
                result = sync_release_branch_to_main(
                    gh, "release/2026-12-05", locked=False, base_branch="main",
                )
                self.assertEqual(result["status"], expected_status)
                self.assertEqual(gh.fast_forward_calls, [])

    def test_sync_release_branch_divergence_warns_without_mutating(self) -> None:
        class FakeGitHub:
            def __init__(self):
                self.fast_forward_calls = []

            def get_branch_sha(self, _branch):
                return "main-sha"

            def compare_branches(self, _base, _head):
                return {"status": "diverged", "ahead_by": 2, "behind_by": 13}

            def fast_forward_branch(self, *args):
                self.fast_forward_calls.append(args)

        gh = FakeGitHub()
        result = sync_release_branch_to_main(
            gh, "release/2026-12-05", locked=False, base_branch="main",
        )
        self.assertEqual(result["status"], "diverged_warning")
        self.assertIn("(ahead_by=13, behind_by=2)", result["warning"])
        self.assertNotIn("(ahead_by=2, behind_by=13)", result["warning"])
        self.assertEqual(gh.fast_forward_calls, [])

    def test_sync_release_branch_skips_locked_branch(self) -> None:
        class FakeGitHub:
            def compare_branches(self, *_args):
                raise AssertionError("locked branches must not be compared")

            def fast_forward_branch(self, *_args):
                raise AssertionError("locked branches must not be mutated")

        result = sync_release_branch_to_main(
            FakeGitHub(), "release/2026-12-05", locked=True, base_branch="main",
        )
        self.assertEqual(result["status"], "skipped_locked")

    def test_github_cli_reconciles_release_protection_with_canonical_payload(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        checks = ["one", "two", "three", "four", "five", "six"]
        with mock.patch.object(rt.GitHubCLI, "_run") as run:
            gh.reconcile_integration_release_protection("release/2026-12-05", checks, locked=True)
        args = run.call_args.args[0]
        payload = json.loads(run.call_args.kwargs["input_text"])
        self.assertTrue(any("branches/release%2F2026-12-05/protection" in arg for arg in args))
        self.assertEqual(payload, build_integration_protection_payload(checks, locked=True))

    def test_github_cli_lists_and_retargets_open_prs(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(rt.GitHubCLI, "_run", return_value='[{"number": 21}]') as run:
            self.assertEqual(gh.list_open_prs_by_base("release/old"), [{"number": 21}])
            self.assertIn("--base", run.call_args.args[0])
        with mock.patch.object(rt.GitHubCLI, "_run") as run:
            gh.retarget_pr_base(21, "release/new")
        self.assertEqual(run.call_args.args[0][-2:], ["--base", "release/new"])

    def test_github_cli_fast_forward_branch_uses_non_force_patch(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(rt.GitHubCLI, "_run") as run:
            gh.fast_forward_branch("release/2026-12-05", "target-sha")
        args = run.call_args.args[0]
        self.assertEqual(args[:3], ["gh", "api", "-X"])
        self.assertIn("PATCH", args)
        self.assertIn(
            "repos/oahcom/AiMemoryBrainArchitecture/git/refs/heads/release/2026-12-05",
            args,
        )
        self.assertEqual(
            json.loads(run.call_args.kwargs["input_text"]),
            {"sha": "target-sha", "force": False},
        )

        dry_run = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=True)
        with mock.patch.object(rt.GitHubCLI, "_run") as dry_run_call:
            dry_run.fast_forward_branch("release/2026-12-05", "target-sha")
        dry_run_call.assert_not_called()

    def test_branch_exists_queries_github_during_dry_run(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=True)
        success = mock.Mock(returncode=0, stdout="{}", stderr="")
        with mock.patch.object(rt.subprocess, "run", return_value=success) as run:
            self.assertTrue(gh.branch_exists("release/2026-12-05"))
        run.assert_called_once_with(
            [
                "gh", "api",
                "repos/oahcom/AiMemoryBrainArchitecture/git/ref/heads/release/2026-12-05",
            ],
            text=True, capture_output=True, timeout=60,
        )

    def test_github_cli_tag_and_branch_existence_are_not_found_aware(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(rt.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="{}", stderr="")):
            self.assertTrue(gh.tag_exists("v2026.12.05"))
            self.assertTrue(gh.branch_exists("release/2026-12-05"))
        missing = mock.Mock(returncode=1, stdout="", stderr="HTTP 404 Not Found")
        with mock.patch.object(rt.subprocess, "run", return_value=missing):
            self.assertFalse(gh.tag_exists("v2026.12.06"))
            self.assertFalse(gh.branch_exists("release/2026-12-06"))


class IntegrationWatchdogTests(unittest.TestCase):
    def test_watchdog_keeps_main_locked_but_today_and_next_writable_before_promotion(self) -> None:
        now = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        today, nxt = rt.daily_release_branches(now)
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = True
        fake.list_release_branches.return_value = []
        fake.reconcile_main_protection.side_effect = lambda checks, locked=True: calls.append(("main", locked))
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, checks, locked=False: calls.append((branch, locked))
        )
        with mock.patch.object(rt, "GitHubCLI", return_value=fake), \
             mock.patch.object(rt, "load_required_checks", return_value=("required",)):
            result = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now)
        self.assertEqual(calls, [("main", True), (today, False), (nxt, False)])
        self.assertEqual(result["locked_branches"], ["main"])

    def test_watchdog_archives_today_only_when_daily_tag_exists(self) -> None:
        now = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        today, nxt = rt.daily_release_branches(now)
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = True
        fake.branch_exists.return_value = True
        fake.list_release_branches.return_value = []
        fake.reconcile_main_protection.return_value = None
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, checks, locked=False: calls.append((branch, locked))
        )
        with mock.patch.object(rt, "GitHubCLI", return_value=fake), \
             mock.patch.object(rt, "load_required_checks", return_value=("required",)):
            result = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now)
        self.assertEqual(calls, [(today, False), (nxt, False)])
        self.assertEqual(result["locked_branches"], ["main"])


class ReleaseTrainLockLifecycleTests(unittest.TestCase):
    def test_dry_run_scans_existing_today_branch_without_freezing_it(self) -> None:
        today, nxt = "release/2026-12-05", "release/2026-12-06"
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "session.sqlite3"
            db.touch()
            gh = mock.Mock()
            gh.branch_exists.return_value = True
            gh.list_ready_prs.return_value = []

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.05"),
                mock.patch.object(rt, "GitHubCLI", return_value=gh),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=True,
                    lock_file=str(Path(td) / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertEqual(result["mode"], "dry_run")
            gh.branch_exists.assert_called_once_with(today)
            gh.list_ready_prs.assert_called_once_with(today_branch=today)
            gh.reconcile_integration_release_protection.assert_not_called()

    def test_noop_rerun_keeps_already_released_today_branch_locked(self) -> None:
        today, nxt = "release/2026-12-05", "release/2026-12-06"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            work.mkdir()

            def git(cwd: Path, *args: str) -> str:
                proc = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True)
                if proc.returncode:
                    raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
                return proc.stdout.strip()

            git(root, "init", "--bare", str(bare))
            git(work, "init", "-b", "main")
            git(work, "config", "user.name", "Test")
            git(work, "config", "user.email", "test@example.invalid")
            (work / "base.txt").write_text("base\n")
            git(work, "add", ".")
            git(work, "commit", "-m", "base")
            git(work, "remote", "add", "origin", str(bare))
            git(work, "push", "origin", "main")
            git(work, "branch", today)
            git(work, "push", "origin", today)

            db = root / "session.sqlite3"
            db.touch()
            protection_calls = []

            def record_protection(branch, _checks, *, locked=False):
                protection_calls.append((branch, locked))

            real_run = rt.GitHubCLI._run

            def local_remote_run(self_gh, args, *, input_text=None, cwd=None, env=None, timeout=None):
                rewritten = [str(bare) if str(arg).startswith("https://github.com/") else arg for arg in args]
                return real_run(
                    self_gh, rewritten, input_text=input_text, cwd=cwd, env=env,
                    timeout=timeout,
                )

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.05"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.ra, "load_release_owners_from_git", return_value={}),
                mock.patch.object(rt.GitHubCLI, "_run", new=local_remote_run),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", side_effect=record_protection),
                mock.patch.object(rt.GitHubCLI, "ensure_branch", return_value=None) as ensure_branch_mock,
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertFalse(result["promoted"])
            self.assertNotIn((today, True), protection_calls)
            self.assertIn((today, False), protection_calls)
            self.assertNotIn((nxt, False), protection_calls)
            ensure_branch_mock.assert_not_called()

    def test_watchdog_syncs_unlocked_branch_and_reports_divergence_without_force_push(self) -> None:
        now = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        today, nxt = rt.daily_release_branches(now)
        stderr = io.StringIO()

        class FakeGitHub:
            def __init__(self, _repo, dry_run=False):
                self.dry_run = dry_run
                self.fast_forward_calls = []
                self.comparisons = []

            def tag_exists(self, _tag):
                return False

            def list_release_branches(self):
                return []

            def branch_exists(self, _branch):
                return True

            def reconcile_main_protection(self, _checks, locked=True):
                pass

            def reconcile_integration_release_protection(self, _branch, _checks, locked=False):
                pass

            def get_branch_sha(self, branch):
                self.target_branches = getattr(self, "target_branches", [])
                self.target_branches.append(branch)
                return "main-target-sha"

            def compare_branches(self, base, head):
                self.comparisons.append((base, head))
                if base == today:
                    return {
                        "status": "ahead", "ahead_by": 1, "behind_by": 0,
                        "commits": [{"sha": "different-paginated-sha"}],
                    }
                return {"status": "diverged", "ahead_by": 2, "behind_by": 13}

            def fast_forward_branch(self, branch, sha):
                self.fast_forward_calls.append((branch, sha))

        fake = FakeGitHub("oahcom/AiMemoryBrainArchitecture")
        with (
            mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
            mock.patch.object(rt.sys, "stderr", stderr),
        ):
            result = rt.ensure_branch_locks(
                "oahcom/AiMemoryBrainArchitecture", now=now,
            )

        self.assertEqual(fake.fast_forward_calls, [(today, "main-target-sha")])
        self.assertIn((today, "main-target-sha"), fake.comparisons)
        self.assertIn((nxt, "main-target-sha"), fake.comparisons)
        self.assertEqual(fake.target_branches, ["main", "main"])
        self.assertIn("diverged from main", stderr.getvalue())
        self.assertIn("(ahead_by=13, behind_by=2)", stderr.getvalue())
        self.assertNotIn("(ahead_by=2, behind_by=13)", stderr.getvalue())
        diverged = next(
            item for item in result["branch_sync"]
            if item.get("status") == "diverged_warning"
        )
        self.assertIn("(ahead_by=13, behind_by=2)", diverged["warning"])
        self.assertIn("no force-push attempted", stderr.getvalue())
        self.assertTrue(
            any(item.get("status") == "diverged_warning" for item in result["branch_sync"])
        )


class LocalGitReplayTests(unittest.TestCase):
    def _git(self, cwd: Path, *args: str) -> subprocess.CompletedProcess:
        command = ["git"]
        if args and args[0] in {"cherry-pick", "commit"}:
            command.extend([
                "-c", "user.name=aimba-release-train",
                "-c", "user.email=release-train@aimba.local",
            ])
        return subprocess.run([*command, *args], cwd=cwd, text=True, capture_output=True)

    def _ok(self, cwd: Path, *args: str) -> str:
        proc = self._git(cwd, *args)
        if proc.returncode:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
        return proc.stdout.strip()

    def _repository(self, root: Path, *, conflict: bool):
        work = root / "work"
        bare = root / "origin.git"
        work.mkdir()
        self._ok(root, "init", "--bare", str(bare))
        self._ok(work, "init", "-b", "main")
        self._ok(work, "config", "user.name", "Test")
        self._ok(work, "config", "user.email", "test@example.invalid")
        (work / "shared.txt").write_text("base\n")
        (work / "conflict.txt").write_text("base\n")
        self._ok(work, "add", ".")
        self._ok(work, "commit", "-m", "base")
        base = self._ok(work, "rev-parse", "HEAD")
        self._ok(work, "remote", "add", "origin", str(bare))
        self._ok(work, "push", "-u", "origin", "main")
        self._ok(work, "checkout", "-b", "release/2026-12-05")
        (work / "conflict.txt").write_text("release version\n" if conflict else "base\n")
        if conflict:
            self._ok(work, "add", "conflict.txt")
            self._ok(work, "commit", "-m", "release conflicting change (#101)")
            conflict_sha = self._ok(work, "rev-parse", "HEAD")
        else:
            conflict_sha = None
        (work / "clean.txt").write_text("release payload\n")
        self._ok(work, "add", "clean.txt")
        self._ok(work, "commit", "-m", "release clean change (#102)")
        clean_sha = self._ok(work, "rev-parse", "HEAD")
        self._ok(work, "push", "origin", "release/2026-12-05")
        self._ok(work, "checkout", "main")
        (work / "hotfix.txt").write_text("emergency hotfix\n")
        if conflict:
            (work / "conflict.txt").write_text("main hotfix version\n")
        self._ok(work, "add", ".")
        self._ok(work, "commit", "-m", "main emergency hotfix")
        main_sha = self._ok(work, "rev-parse", "HEAD")
        self._ok(work, "push", "origin", "main")
        clone = root / "clone"
        self._ok(root, "clone", "--no-tags", "--single-branch", "--branch", "main", str(bare), str(clone))
        return work, bare, clone, base, main_sha, conflict_sha, clean_sha

    def test_single_branch_clone_fetches_explicit_release_refspec(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-fetch-test-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, _main, _conflict, _clean = self._repository(root, conflict=False)
            sha = fetch_release_branch(
                lambda refspec: self._ok(clone, "fetch", "origin", refspec),
                lambda ref: self._ok(clone, "rev-parse", "--verify", ref),
                "release/2026-12-05",
            )
            self.assertEqual(sha, self._ok(clone, "rev-parse", "refs/remotes/origin/release/2026-12-05"))
            self.assertEqual(self._ok(clone, "rev-parse", "--is-shallow-repository"), "false")

    def test_release_branch_already_ancestor_of_main_has_no_preintegrated_commits(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-already-promoted-") as tmp:
            root = Path(tmp)
            work = root / "work"
            bare = root / "origin.git"
            work.mkdir()
            self._ok(root, "init", "--bare", str(bare))
            self._ok(work, "init", "-b", "main")
            self._ok(work, "config", "user.name", "Test")
            self._ok(work, "config", "user.email", "test@example.invalid")
            (work / "base.txt").write_text("base\n")
            self._ok(work, "add", ".")
            self._ok(work, "commit", "-m", "base")
            self._ok(work, "remote", "add", "origin", str(bare))
            self._ok(work, "push", "-u", "origin", "main")
            self._ok(work, "branch", "release/2026-12-05")
            self._ok(work, "push", "origin", "release/2026-12-05")
            (work / "main-only.txt").write_text("main advancement\n")
            self._ok(work, "add", ".")
            self._ok(work, "commit", "-m", "main advanced after release branch creation")
            main_sha = self._ok(work, "rev-parse", "HEAD")
            self._ok(work, "push", "origin", "main")
            clone = root / "clone"
            self._ok(root, "clone", "--no-tags", "--single-branch", "--branch", "main", str(bare), str(clone))
            self._ok(clone, "fetch", "origin", "refs/heads/release/2026-12-05:refs/remotes/origin/release/2026-12-05")
            release_sha = self._ok(clone, "rev-parse", "--verify", "refs/remotes/origin/release/2026-12-05")
            commits = self._ok(clone, "rev-list", "--reverse", f"{main_sha}..refs/remotes/origin/release/2026-12-05")
            self.assertEqual(commits, "")
            self.assertEqual(self._ok(clone, "merge-base", "--is-ancestor", release_sha, main_sha), "")

            staging_sha, replayed, ejected = initialize_staging_branch(
                "release-staging/2026-12-05", main_sha, [],
                lambda args: self._git(clone, *args),
            )
            self.assertEqual(staging_sha, main_sha)
            self.assertEqual(replayed, [])
            self.assertEqual(ejected, [])
            self.assertEqual(self._ok(clone, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(self._ok(clone, "log", "-1", "--format=%s"), "main advanced after release branch creation")
            self.assertEqual((clone / "main-only.txt").read_text(), "main advancement\n")

    def test_integration_ancestry_git_error_fails_closed_without_replay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-ancestry-error-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, main_sha, _conflict, _clean = self._repository(root, conflict=False)
            self._ok(
                clone, "fetch", "origin",
                "refs/heads/release/2026-12-05:refs/remotes/origin/release/2026-12-05",
            )
            integration_ref = "refs/remotes/origin/release/2026-12-05"
            calls = []

            def failing_ancestry(args):
                calls.append(list(args))
                if args[:3] == ["merge-base", "--is-ancestor", main_sha]:
                    return subprocess.CompletedProcess(args, 128, "", "fatal: bad object injected")
                return self._git(clone, *args)

            with self.assertRaisesRegex(RuntimeError, r"returncode=128.*fatal: bad object injected"):
                initialize_staging_branch(
                    "release-staging/2026-12-05", main_sha, [], failing_ancestry,
                    integration_ref=integration_ref,
                )

            self.assertEqual(calls, [["merge-base", "--is-ancestor", main_sha, integration_ref]])
            self.assertFalse(any(args and args[0] == "checkout" for args in calls))
            self.assertFalse(any("cherry-pick" in args for args in calls))

    def test_main_hotfix_and_release_commit_replay_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-replay-clean-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, main_sha, _conflict, clean_sha = self._repository(root, conflict=False)
            self._ok(clone, "checkout", "-b", "release-staging/2026-12-05", main_sha)
            verified = [{"commit": {"sha": clean_sha}, "pr_number": 102}]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: self._git(clone, *args),
            )
            self.assertEqual([item["pr_number"] for item in replayed], [102])
            self.assertEqual(ejected, [])
            self.assertEqual((clone / "hotfix.txt").read_text(), "emergency hotfix\n")
            self.assertEqual((clone / "clean.txt").read_text(), "release payload\n")
            self.assertEqual(self._ok(clone, "merge-base", "--is-ancestor", main_sha, "HEAD"), "")

    def test_cherry_pick_conflict_aborts_and_later_verified_commit_survives(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-replay-conflict-") as tmp:
            root = Path(tmp)
            _work, _bare, clone, _base, main_sha, conflict_sha, clean_sha = self._repository(root, conflict=True)
            self._ok(clone, "checkout", "-b", "release-staging/2026-12-05", main_sha)
            verified = [
                {"commit": {"sha": conflict_sha}, "pr_number": 101},
                {"commit": {"sha": clean_sha}, "pr_number": 102},
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: self._git(clone, *args),
            )
            self.assertEqual([item["pr_number"] for item in replayed], [102])
            self.assertEqual(ejected, [{
                "number": 101,
                "commit": conflict_sha,
                "reason": "cherry_pick_conflict_after_main_hotfix",
            }])
            self.assertEqual((clone / "conflict.txt").read_text(), "main hotfix version\n")
            self.assertEqual((clone / "hotfix.txt").read_text(), "emergency hotfix\n")
            self.assertEqual((clone / "clean.txt").read_text(), "release payload\n")
            self.assertEqual(self._ok(clone, "status", "--porcelain"), "")

    def test_merge_tree_precheck_skips_commit_that_would_conflict_on_release_merge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-merge-tree-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release has C1 (v0->v1), C2 (v1->v2 on same line, not in batch), C3 (unrelated clean.txt)
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #201")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #202")
            (repo / "clean.txt").write_text("clean\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #203")
            c3 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = self._ok(repo, "rev-parse", "HEAD")

            # Cherry-picking C1 alone onto main would conflict when release merges main (v0->v1 vs v0->v2)
            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            verified = [
                {"commit": {"sha": c1}, "pr_number": 201},
                {"commit": {"sha": c3}, "pr_number": 203},
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: self._git(repo, *args), convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed], [203])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 201)
            self.assertIn("merge_back_conflict_with_release_branch", ejected[0]["reason"])
            self.assertIn("shared.txt", ejected[0]["reason"])
            # Resulting staging HEAD merges cleanly back into release
            staging_head = self._ok(repo, "rev-parse", "HEAD")
            mt = self._git(repo, "merge-tree", "--write-tree", release_sha, staging_head)
            self.assertEqual(mt.returncode, 0)

    def test_top_up_replayed_slots_counts_only_successful_cherry_picks(self) -> None:
        from scripts.ci.release_train_selection_replay import _top_up_replayed_slots

        with tempfile.TemporaryDirectory(prefix="release-top-up-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "dep.txt").write_text("dep0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #300")
            c0 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #301")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "dep.txt").write_text("dep1\n")
            self._ok(repo, "commit", "-am", "PR #302")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #303")
            c3 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "ok1.txt").write_text("1\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #304")
            c4 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "ok2.txt").write_text("2\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #305")
            c5 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c5

            # Initial slice of size 2 = [c1, c2]: c1 fails merge-tree, c2 fails cherry-pick -> 0 replayed
            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            run_git = lambda args: self._git(repo, *args)
            by_sha = {c0: 300, c1: 301, c2: 302, c3: 303, c4: 304, c5: 305}
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c1}, "pr_number": 301}, {"commit": {"sha": c2}, "pr_number": 302}],
                run_git,
                convergence_ref=release_sha,
            )
            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 2)

            batch_state = {"partial_batch": True, "selected_commits": 2}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c1, c2, c4, c5], set(), 2, replayed, ejected,
                effective_max=2, convergence_ref=release_sha,
                run_audit_fn=lambda shas: ([{"commit": {"sha": s}, "pr_number": by_sha[s]} for s in shas], []),
                run_git=run_git, batch_state=batch_state,
            )
            self.assertIsNotNone(new_head)
            self.assertEqual([item["pr_number"] for item in replayed], [304, 305])
            self.assertEqual(batch_state["selected_commits"], 2)
            self.assertTrue(batch_state["partial_batch"])
            self.assertTrue(batch_state["has_isolated_commits"])
            # Resulting HEAD merges cleanly back into release
            mt = self._git(repo, "merge-tree", "--write-tree", release_sha, new_head)
            self.assertEqual(mt.returncode, 0)

    def test_batch_merge_tree_allows_original_plus_fix_commit_together(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-batch-fix-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # C1 changes v0->v1, C2 (fix) changes v1->v2 on the same line
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #401")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #402 fix")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c2

            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c1}, "pr_number": 401}, {"commit": {"sha": c2}, "pr_number": 402}],
                lambda args: self._git(repo, *args),
                convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed], [401, 402])
            self.assertEqual(ejected, [])
            self.assertEqual((repo / "shared.txt").read_text(), "v2\n")

    def test_audit_skips_ejected_label_until_label_is_removed(self) -> None:
        sha = "a" * 40
        labels = [{"name": "release-ejected"}]
        meta = {
            "number": 501,
            "state": "MERGED",
            "mergedAt": "2026-12-11T00:00:00Z",
            "baseRefName": "release/2026-12-11",
            "mergeCommit": {"oid": sha},
            "labels": labels,
        }
        verify_calls = []
        verified, unverified = audit_integrated_commits(
            [{"sha": sha, "subject": "feat: bad (#501)"}],
            lambda _n: meta,
            lambda m: (verify_calls.append(m["number"]), (True, "ok"))[1],
            integration_branch="release/2026-12-11",
        )
        self.assertEqual(verified, [])
        self.assertEqual(unverified, [])
        self.assertEqual(verify_calls, [])

        # Once the label is removed, the train audits it again normally
        labels.clear()
        verified2, unverified2 = audit_integrated_commits(
            [{"sha": sha, "subject": "feat: bad (#501)"}],
            lambda _n: meta,
            lambda m: (verify_calls.append(m["number"]), (True, "ok"))[1],
            integration_branch="release/2026-12-11",
        )
        self.assertEqual(len(verified2), 1)
        self.assertEqual(unverified2, [])
        self.assertEqual(verify_calls, [501])

    def test_conflict_file_filtering_keeps_original_plus_fix_and_marks_transient(self) -> None:
        with tempfile.TemporaryDirectory(prefix="release-conflict-filter-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            (repo / "other.txt").write_text("o0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release has: A (other.txt o0->o1), C1 (shared.txt v0->v1), C2 (shared.txt v1->v2), A2 (other.txt o1->o2, not in batch)
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "other.txt").write_text("o1\n")
            self._ok(repo, "commit", "-am", "PR #601")
            a1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #602")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #603 fix")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "other.txt").write_text("o2\n")
            self._ok(repo, "commit", "-am", "PR #604")
            release_sha = self._ok(repo, "rev-parse", "HEAD")

            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            replayed, ejected = replay_verified_commits(
                [
                    {"commit": {"sha": a1}, "pr_number": 601},
                    {"commit": {"sha": c1}, "pr_number": 602},
                    {"commit": {"sha": c2}, "pr_number": 603},
                ],
                lambda args: self._git(repo, *args),
                convergence_ref=release_sha,
            )
            # Only A (#601) touched conflicted other.txt; C1+C2 (#602, #603) stay together!
            self.assertEqual([item["pr_number"] for item in replayed], [602, 603])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 601)
            self.assertTrue(ejected[0].get("transient"))

            # eject_replay_failures must NOT permanently stamp release-ejected on transient deferrals
            from scripts.ci.release_train_integration import eject_replay_failures
            called = []
            class _StubGH:
                def eject_pr(self, pr_num: int, reason: str, *, is_integrated: bool = False) -> None:
                    called.append((pr_num, reason, is_integrated))
            eject_replay_failures(_StubGH(), ejected, "release/2026-12-11")
            self.assertEqual(called, [])

    def test_top_up_replayed_slots_fails_closed_on_unverified_when_isolation_disabled(self) -> None:
        from scripts.ci.release_train_selection_replay import _top_up_replayed_slots
        from scripts.ci import release_train_selection_replay as rtsr

        with self.assertRaises(rtsr.IntegrationAuditBlockedError):
            _top_up_replayed_slots(
                None, "/tmp", ["a" * 40, "b" * 40], set(), 1, [], [],
                effective_max=2, convergence_ref="HEAD",
                run_audit_fn=lambda shas: ([], [{"pr_number": 701, "reason": "missing evidence"}]),
                run_git=lambda _a: None, batch_state={}, isolate_unverified=False,
            )

    def test_replay_records_replayed_sha_for_phase1c_zero_double_replay(self) -> None:
        from scripts.ci.release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head

        with tempfile.TemporaryDirectory(prefix="release-zero-double-replay-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "base.txt").write_text("base\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            base_sha = self._ok(repo, "rev-parse", "HEAD")

            # Diverge main with an unrelated hotfix
            (repo / "hotfix.txt").write_text("hotfix\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "hotfix on main")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release/today branches from base_sha with two commits
            self._ok(repo, "checkout", "-b", "release/2026-12-11", base_sha)
            (repo / "a.txt").write_text("a\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #801")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "b.txt").write_text("b\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "PR #802")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c2

            # Phase 0 replays c1, c2 onto main_sha
            self._ok(repo, "checkout", "-b", "release-staging/2026-12-11", main_sha)
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c1}, "pr_number": 801}, {"commit": {"sha": c2}, "pr_number": 802}],
                lambda args: self._git(repo, *args),
                convergence_ref=release_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 2)
            r1 = replayed[0]["replayed_sha"]
            r2 = replayed[1]["replayed_sha"]
            phase0_head = self._ok(repo, "rev-parse", "HEAD")
            self.assertEqual(r2, phase0_head)
            self.assertNotEqual(r1, c1)
            self.assertNotEqual(r2, c2)

            # Phase 1C receives replayed SHAs and fast-forwards directly to exact phase0_head (no second cherry-pick!)
            cands = [
                PromotionCandidate(sha=r1, pr_number=801, head_sha=c1, is_open_pr=False),
                PromotionCandidate(sha=r2, pr_number=802, head_sha=c2, is_open_pr=False),
            ]
            seen_ci_shas = []
            promo_sha, accepted, promo_ejected = isolate_and_build_promotion_head(
                cands,
                base_sha=main_sha,
                staging_branch="release-staging/split-test",
                repo_dir=str(repo),
                verify_candidate_ci=lambda sha, _s: (seen_ci_shas.append(sha), (True, []))[1],
                convergence_ref=release_sha,
            )
            self.assertEqual(promo_ejected, [])
            self.assertEqual([c.pr_number for c in accepted], [801, 802])
            self.assertEqual(promo_sha, phase0_head)
            self.assertEqual(seen_ci_shas, [phase0_head])

    def test_owner_reject_isolation_blocks_on_merge_tree_conflict_with_release(self) -> None:
        from scripts.ci.release_train_owner_rejection import ReplayConflictError, isolate_and_replay_remaining_prs
        from scripts.ci.release_train_promotion_split import PromotionCandidate, _resolve_candidate_commit_shas

        with tempfile.TemporaryDirectory(prefix="release-owner-reject-mt-") as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            self._ok(repo, "init", "-b", "main")
            self._ok(repo, "config", "user.name", "Tester")
            self._ok(repo, "config", "user.email", "tester@example.com")
            (repo / "shared.txt").write_text("v0\n")
            self._ok(repo, "add", ".")
            self._ok(repo, "commit", "-m", "base")
            main_sha = self._ok(repo, "rev-parse", "HEAD")

            # release has C1 (v0->v1) and C2 (v1->v2 on same line)
            self._ok(repo, "checkout", "-b", "release/2026-12-11")
            (repo / "shared.txt").write_text("v1\n")
            self._ok(repo, "commit", "-am", "PR #901")
            c1 = self._ok(repo, "rev-parse", "HEAD")
            (repo / "shared.txt").write_text("v2\n")
            self._ok(repo, "commit", "-am", "PR #902")
            c2 = self._ok(repo, "rev-parse", "HEAD")
            release_sha = c2

            # If Owner rejects PR #902 and tries to replay PR #901 alone, main(v1) vs release(v2) conflicts on merge-back
            cands = [
                PromotionCandidate(sha=c1, pr_number=901, head_sha=c1, is_open_pr=False),
                PromotionCandidate(sha=c2, pr_number=902, head_sha=c2, is_open_pr=False),
            ]
            with self.assertRaises(ReplayConflictError) as ctx:
                isolate_and_replay_remaining_prs(
                    cands,
                    rejected_prs=[902],
                    base_sha=main_sha,
                    staging_branch="release-staging/owner-mt",
                    repo_dir=str(repo),
                    resolve_candidate_commits=_resolve_candidate_commit_shas,
                    convergence_ref=release_sha,
                )
            self.assertIn("shared.txt", str(ctx.exception))
            self.assertTrue(
                any("merge_back_conflict_with_release_branch" in str(it.get("reason", "")) for it in ctx.exception.conflict_chain)
            )



if __name__ == "__main__":
    unittest.main()
