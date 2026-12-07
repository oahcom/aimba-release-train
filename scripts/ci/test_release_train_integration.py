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
                "mergeCommit": {"oid": "a" * 40},
            }

        verified, unverified = audit_integrated_commits(
            commits, fetch, lambda meta: (meta["number"] == 12, "2/2 evidence missing"),
        )
        self.assertEqual(fetched, [12, 13])
        self.assertEqual([item["pr_number"] for item in verified], [12])
        self.assertEqual([item["pr_number"] for item in unverified], [13, None])
        self.assertIn("PR unavailable", unverified[0]["reason"])

    def test_audit_rejects_commit_that_does_not_match_pr_squash_sha(self) -> None:
        commits = [{"sha": "a" * 40, "subject": "tampered content (#14)"}]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda _number: {"number": 14, "mergeCommit": {"oid": "b" * 40}},
            lambda _meta: True,
        )
        self.assertEqual(verified, [])
        self.assertIn("does not match", unverified[0]["reason"])

    def test_should_keep_only_promoted_today_locked(self) -> None:
        today, nxt = "release/2026-12-05", "release/2026-12-06"
        self.assertFalse(should_keep_release_branch_locked(today, today_branch=today, next_branch=nxt))
        self.assertTrue(should_keep_release_branch_locked(
            today, today_branch=today, next_branch=nxt, promoted_today=True,
        ))
        self.assertFalse(should_keep_release_branch_locked(
            nxt, today_branch=today, next_branch=nxt, promoted_today=True,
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
        fake.reconcile_main_protection.return_value = None
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, checks, locked=False: calls.append((branch, locked))
        )
        with mock.patch.object(rt, "GitHubCLI", return_value=fake), \
             mock.patch.object(rt, "load_required_checks", return_value=("required",)):
            result = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now)
        self.assertEqual(calls, [(today, True), (nxt, False)])
        self.assertEqual(result["locked_branches"], ["main", today])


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
                mock.patch.object(rt.GitHubCLI, "ensure_branch", return_value=None),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertFalse(result["promoted"])
            self.assertIn((today, True), protection_calls)
            self.assertNotIn((today, False), protection_calls)
            self.assertIn((nxt, False), protection_calls)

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


if __name__ == "__main__":
    unittest.main()
