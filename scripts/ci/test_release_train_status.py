#!/usr/bin/env python3
"""Unit tests for public release-train status and PR boarding preflight."""
from __future__ import annotations

import datetime as dt
import errno
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(CI_DIR))

import release_train
import release_train_status as status

release_train_status = status

REQUIRED = release_train.REQUIRED_CHECKS
HEAD = "abcdef1234567890abcdef1234567890abcdef12"
WORKER = "11111111-1111-4111-8111-111111111111"
REVIEWER_1 = "22222222-2222-4222-8222-222222222222"
REVIEWER_2 = "33333333-3333-4333-8333-333333333333"


def good_evidence(
    reply1="Review complete.\nFinal Verdict: APPROVE",
    reply2="Independent review.\nFinal Verdict: APPROVE",
):
    return (
        "<!-- AIMBA_REVIEW_EVIDENCE: "
        + json.dumps({
            "head_sha": HEAD,
            "worker_session": WORKER,
            "reviewer_1": REVIEWER_1,
            "reviewer_2": REVIEWER_2,
            "verdict": "APPROVE_2X",
            "reviewer_1_reply": reply1,
            "reviewer_2_reply": reply2,
        })
        + " -->"
    )


def green_checks():
    return [
        {
            "id": i,
            "name": name,
            "status": "completed",
            "conclusion": "success",
            "created_at": f"2026-12-05T00:00:{i:02d}Z",
            "app": {"id": release_train.REQUIRED_CHECKS_APP_ID},
        }
        for i, name in enumerate(REQUIRED, 1)
    ]


def good_pr(**overrides):
    data = {
        "number": 42,
        "head_sha": HEAD,
        "base_branch": "release/2026-12-05",
        "state": "open",
        "is_draft": False,
        "labels": [{"name": release_train.READY_LABEL}],
        "check_runs": green_checks(),
        "comments": [good_evidence()],
    }
    data.update(overrides)
    return data


def good_train(**overrides):
    data = {
        "train_status": "OPEN_FOR_INTEGRATION",
        "active_integration_branch": "release/2026-12-05",
        "today_branch": "release/2026-12-05",
        "next_branch": "release/2026-12-06",
        "reason": "Open",
    }
    data.update(overrides)
    return data


class WriteReadTests(unittest.TestCase):

    def test_atomic_write_permissions_and_public_allowlist(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "status.json"
            old = os.umask(0o077)
            try:
                ok = status.write_train_status(
                    path,
                    state="running",
                    phase="started",
                    today_branch="release/2026-12-05",
                    next_branch="release/2026-12-06",
                    target_sha=HEAD,
                    accepted_prs=["42", "invalid", 43],
                    ejected_prs=[
                        {"number": "44", "reason": "x" * 300},
                        {"number": "46", "reason": "GH_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"},
                        45,
                        {"number": "bad", "reason": "ignored"},
                    ],
                    error=(
                        "GH_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 "
                        "prompt: secret content"
                    ),
                    started_at="2026-12-05T00:00:00Z",
                )
            finally:
                os.umask(old)

            self.assertTrue(ok)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], 1)
            self.assertEqual(data["accepted_prs"], [42, 43])
            self.assertEqual(data["ejected_prs"], [
                {"number": 44, "reason": "x" * 200},
                {"number": 46, "reason": "[REDACTED]"},
                45,
            ])
            self.assertEqual(
                set(data),
                {
                    "schema_version", "state", "phase", "today_branch",
                    "next_branch", "target_sha", "accepted_prs",
                    "ejected_prs", "error", "started_at", "updated_at", "pid",
                },
            )
            self.assertEqual(data["error"], "[REDACTED]")
            self.assertFalse(list(Path(td).glob(".release-status-*")))

    def test_unwritable_path_is_best_effort(self):
        self.assertFalse(status.write_train_status(
            "/proc/release-train-status/status.json",
            state="running",
            phase="started",
            today_branch="today",
            next_branch="next",
        ))

    def test_read_missing_corrupt_and_valid(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "status.json"

            self.assertIsNone(status.read_train_status(path))

            path.write_text("{broken", encoding="utf-8")
            self.assertIsNone(status.read_train_status(path))

            path.write_text("[]", encoding="utf-8")
            self.assertIsNone(status.read_train_status(path))

            path.write_text('{"state":"running"}', encoding="utf-8")
            self.assertEqual(
                status.read_train_status(path),
                {"state": "running"},
            )

    def test_status_path_for_lock(self):
        self.assertEqual(
            status.status_path_for_lock("/tmp/train/train.lock"),
            Path("/tmp/train/status.json"),
        )

    def test_multiline_prompt_and_environment_are_redacted(self):
        self.assertEqual(
            status._safe_error(
                "operation failed\nprompt: private instructions\n"
                "secret=value"
            ),
            "[REDACTED]",
        )
        self.assertEqual(
            status._safe_error(
                "failure\nENVIRONMENT_VARIABLES:\nTOKEN=secret"
            ),
            "[REDACTED]",
        )


class ClassificationTests(unittest.TestCase):

    def classify(self, **overrides):
        args = {
            "today_branch": "today",
            "next_branch": "next",
            "promoted_today": False,
            "today_branch_locked": False,
            "staging_branch_active": False,
        }
        args.update(overrides)
        return status.classify_train_state(**args)

    def test_open_for_integration(self):
        result = self.classify()
        self.assertEqual(
            result["train_status"],
            "OPEN_FOR_INTEGRATION",
        )
        self.assertEqual(result["active_integration_branch"], "today")

    def test_promoted_today_next_open(self):
        result = self.classify(
            promoted_today=True,
            today_branch_locked=False,
        )
        self.assertEqual(
            result["train_status"],
            "OPEN_FOR_INTEGRATION",
        )
        self.assertEqual(result["active_integration_branch"], "today")

    def test_locked_unexpected(self):
        result = self.classify(today_branch_locked=True)
        self.assertEqual(result["train_status"], "LOCKED_UNEXPECTED")
        self.assertIsNone(result["active_integration_branch"])

    def test_staging_branch_triggers_running(self):
        result = self.classify(staging_branch_active=True)
        self.assertEqual(result["train_status"], "TRAIN_RUNNING")
        self.assertIsNone(result["active_integration_branch"])

    def test_local_running_triggers_running(self):
        result = self.classify(local_status={"state": "running"})
        self.assertEqual(result["train_status"], "TRAIN_RUNNING")

    def test_esrch_running_pid_is_dead(self):
        with mock.patch.object(
            status.os, "kill", side_effect=ProcessLookupError(errno.ESRCH, "dead")
        ):
            result = self.classify(
                local_status={"state": "running", "pid": 123}
            )
        self.assertNotEqual(result["train_status"], "TRAIN_RUNNING")

    def test_eperm_running_pid_is_alive(self):
        with mock.patch.object(
            status.os, "kill", side_effect=PermissionError(errno.EPERM, "denied")
        ):
            result = self.classify(
                local_status={"state": "running", "pid": 123}
            )
        self.assertEqual(result["train_status"], "TRAIN_RUNNING")

    def test_oserror_esrch_running_pid_is_dead(self):
        with mock.patch.object(
            status.os, "kill",
            side_effect=OSError(errno.ESRCH, "no such process"),
        ):
            result = self.classify(
                local_status={"state": "running", "pid": 123}
            )
        self.assertNotEqual(result["train_status"], "TRAIN_RUNNING")

    def test_oserror_eperm_running_pid_is_alive(self):
        with mock.patch.object(
            status.os, "kill",
            side_effect=OSError(errno.EPERM, "permission denied"),
        ):
            result = self.classify(
                local_status={"state": "running", "pid": 123}
            )
        self.assertEqual(result["train_status"], "TRAIN_RUNNING")

    def test_invalid_running_pid_is_dead(self):
        for pid in (0, -1, "invalid"):
            with self.subTest(pid=pid):
                result = self.classify(
                    local_status={"state": "running", "pid": pid}
                )
                self.assertNotEqual(
                    result["train_status"], "TRAIN_RUNNING"
                )

    def test_running_snapshot_older_than_max_hold_is_stale(self):
        now = dt.datetime(2026, 12, 5, 20, 0, tzinfo=dt.timezone.utc)
        result = self.classify(
            local_status={
                "state": "running",
                "updated_at": "2026-12-05T16:29:59Z",
            },
            now=now,
        )
        self.assertNotEqual(result["train_status"], "TRAIN_RUNNING")

    def test_running_snapshot_invalid_timestamp_is_stale(self):
        result = self.classify(
            local_status={
                "state": "running",
                "updated_at": "not-a-timestamp",
            }
        )
        self.assertNotEqual(result["train_status"], "TRAIN_RUNNING")

    def test_running_snapshot_without_metadata_remains_compatible(self):
        result = self.classify(local_status={"state": "running"})
        self.assertEqual(result["train_status"], "TRAIN_RUNNING")

    def test_running_after_promotion_targets_next(self):
        result = self.classify(
            promoted_today=True,
            staging_branch_active=True,
            today_branch_locked=True,
        )
        self.assertIsNone(result["active_integration_branch"])


class BoardingTests(unittest.TestCase):

    def evaluate(
        self,
        pr=None,
        train=None,
        repo="oahcom/AiMemoryBrainArchitecture",
        require_ready_label=False,
    ):
        return status.evaluate_pr_boarding(
            pr or good_pr(),
            train_state=train or good_train(),
            required_checks=REQUIRED,
            repo=repo,
            require_ready_label=require_ready_label,
        )

    def test_valid_two_of_two_evidence_and_six_green_checks(self):
        result = self.evaluate()
        self.assertTrue(result["eligible"], result["blocking_reasons"])
        self.assertEqual(result["checks_status"], "SUCCESS")
        self.assertTrue(result["review_evidence_ok"])
        self.assertEqual(len(result["verdict_checks"]), 2)
        self.assertEqual(result["blocking_reasons"], [])
        self.assertIn("ready to board", result["next_action"])

    def test_nonstandard_pass_verdict_rejected(self):
        result = self.evaluate(
            pr=good_pr(
                comments=[good_evidence(
                    "Final Verdict: PASS",
                    "Final Verdict: APPROVE",
                )]
            )
        )
        self.assertFalse(result["eligible"])
        self.assertTrue(any(
            "reviewer_1" in reason and "rejected" in reason
            for reason in result["blocking_reasons"]
        ))
        self.assertIn("strict APPROVE", result["next_action"])

    def test_multiline_evidence_rejected(self):
        multiline = (
            "<!-- AIMBA_REVIEW_EVIDENCE:"
            + json.dumps(
                {"head_sha": HEAD, "worker": WORKER,
                 "reviewer_1": REVIEWER_1, "reviewer_2": REVIEWER_2},
                indent=2,
            )
            + " -->"
        )
        result = self.evaluate(pr=good_pr(comments=[multiline]))
        self.assertFalse(result["eligible"])
        self.assertTrue(any("single-line JSON" in reason for reason in result["blocking_reasons"]))

    def test_missing_pending_and_failed_required_checks(self):
        cases = [
            ([], "PENDING"),
            ([{
                "name": REQUIRED[0],
                "status": "in_progress",
                "conclusion": None,
                "app": {"id": release_train.REQUIRED_CHECKS_APP_ID},
            }], "PENDING"),
            ([{
                "name": REQUIRED[0],
                "status": "completed",
                "conclusion": "failure",
                "app": {"id": release_train.REQUIRED_CHECKS_APP_ID},
            }], "FAILURE"),
        ]

        for runs, expected in cases:
            with self.subTest(expected=expected):
                result = self.evaluate(
                    pr=good_pr(check_runs=runs)
                )
                self.assertFalse(result["eligible"])
                self.assertEqual(result["checks_status"], expected)
                self.assertIn("CI checks", result["next_action"])

    def test_wrong_base_branch(self):
        result = self.evaluate(
            pr=good_pr(base_branch="release/2026-12-01")
        )
        self.assertFalse(result["eligible"])
        self.assertTrue(any(
            "Base branch mismatch" in reason
            for reason in result["blocking_reasons"]
        ))
        self.assertEqual(
            result["next_action"],
            "Run: gh api -X PATCH repos/oahcom/AiMemoryBrainArchitecture/pulls/42 -f base=release/2026-12-05",
        )

    def test_main_base_is_eligible_for_release_train(self):
        result = self.evaluate(pr=good_pr(base_branch="main"))
        self.assertTrue(result["eligible"], result["blocking_reasons"])
        self.assertEqual(result["blocking_reasons"], [])
        self.assertEqual(
            result["expected_base_branch"],
            "release/2026-12-05",
        )
        self.assertIn("22:00 CST", result["next_action"])
        self.assertIn("gh api -X PATCH", result["next_action"])
        self.assertIn(
            "base=release/2026-12-05",
            result["next_action"],
        )

    def test_custom_repo_is_used_in_base_update_command(self):
        result = self.evaluate(
            pr=good_pr(base_branch="release/2026-12-01"),
            repo="example/custom-repo",
        )
        self.assertIn(
            "gh api -X PATCH repos/example/custom-repo/pulls/42 "
            "-f base=release/2026-12-05",
            result["next_action"],
        )

    def test_running_train_blocks_boarding(self):
        result = self.evaluate(
            train=good_train(
                train_status="TRAIN_RUNNING",
                active_integration_branch=None,
            )
        )
        self.assertFalse(result["eligible"])
        self.assertTrue(any(
            "TRAIN_RUNNING" in reason
            for reason in result["blocking_reasons"]
        ))
        self.assertIn("Wait for the release train", result["next_action"])
        self.assertFalse(any(
            "Base branch mismatch" in reason
            for reason in result["blocking_reasons"]
        ))

    def test_unexpected_lock_blocks_boarding(self):
        result = self.evaluate(
            train=good_train(
                train_status="LOCKED_UNEXPECTED",
                active_integration_branch=None,
            )
        )
        self.assertFalse(result["eligible"])
        self.assertIn("unexpected branch lock", result["next_action"])
        self.assertFalse(any(
            "Base branch mismatch" in reason
            for reason in result["blocking_reasons"]
        ))

    def test_blocking_label_rejected(self):
        result = self.evaluate(
            pr=good_pr(
                labels=[
                    {"name": release_train.READY_LABEL},
                    {"name": release_train.BLOCKING_LABELS[0]},
                ]
            )
        )
        self.assertFalse(result["eligible"])
        self.assertTrue(any(
            "Blocking labels" in reason
            for reason in result["blocking_reasons"]
        ))

    def test_missing_ready_label_rejected(self):
        result = self.evaluate(pr=good_pr(labels=[]))
        self.assertTrue(result["eligible"], result["blocking_reasons"])
        self.assertFalse(result["provenance_verified"])
        self.assertFalse(any(
            release_train.READY_LABEL in reason
            for reason in result["blocking_reasons"]
        ))

        strict_result = self.evaluate(
            pr=good_pr(labels=[]),
            require_ready_label=True,
        )
        self.assertFalse(strict_result["eligible"])
        self.assertTrue(any(
            release_train.READY_LABEL in reason
            for reason in strict_result["blocking_reasons"]
        ))
        self.assertIn(
            f"Add the {release_train.READY_LABEL} label",
            strict_result["next_action"],
        )

    def test_closed_and_draft_rejected(self):
        for overrides in (
            {"state": "closed"},
            {"is_draft": True},
        ):
            with self.subTest(overrides=overrides):
                result = self.evaluate(pr=good_pr(**overrides))
                self.assertFalse(result["eligible"])

    def test_alternate_github_field_names(self):
        pr = {
            "number": 42,
            "headRefOid": HEAD,
            "baseRefName": "release/2026-12-05",
            "state": "open",
            "isDraft": False,
            "labels": [release_train.READY_LABEL],
            "check_runs": green_checks(),
            "comments": [good_evidence()],
        }
        result = self.evaluate(pr=pr)
        self.assertTrue(result["eligible"], result["blocking_reasons"])

    def test_invalid_evidence_sha_is_not_selected(self):
        evidence = json.loads(
            good_evidence().split(
                "<!-- AIMBA_REVIEW_EVIDENCE: ", 1
            )[1].rsplit(" -->", 1)[0]
        )
        evidence["head_sha"] = "abcdef"
        comment = (
            "<!-- AIMBA_REVIEW_EVIDENCE: "
            + json.dumps(evidence)
            + " -->"
        )
        result = self.evaluate(pr=good_pr(comments=[comment]))
        self.assertFalse(result["eligible"])


class ScopeTests(unittest.TestCase):

    def test_running_to_promoted(self):
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")
            path = status.status_path_for_lock(lock)

            with status.train_status_scope(lock) as scope:
                scope.mark_running("today", "next")
                self.assertEqual(
                    status.read_train_status(path)["state"],
                    "running",
                )
                scope.mark_finished(
                    state="promoted",
                    phase="completed",
                    target_sha=HEAD,
                    accepted_prs=[42],
                )

            result = status.read_train_status(path)
            self.assertEqual(result["state"], "promoted")
            self.assertEqual(result["target_sha"], HEAD)
            self.assertEqual(result["accepted_prs"], [42])

    def test_explicit_status_file_overrides_lock_directory(self):
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")
            explicit = Path(td) / "public" / "status.json"

            with status.train_status_scope(
                lock, status_file=str(explicit)
            ) as scope:
                scope.mark_running("today", "next")

            self.assertEqual(
                status.read_train_status(explicit)["state"],
                "running",
            )
            self.assertFalse(
                status.status_path_for_lock(lock).exists()
            )

    def test_running_to_idle(self):
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")

            with status.train_status_scope(lock) as scope:
                scope.mark_running("today", "next")
                scope.mark_finished(
                    state="idle",
                    phase="completed",
                )

            result = status.read_train_status(
                status.status_path_for_lock(lock)
            )
            self.assertEqual(result["state"], "idle")

    def test_running_to_failed_on_exception(self):
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")

            with self.assertRaisesRegex(RuntimeError, "business failure"):
                with status.train_status_scope(lock) as scope:
                    scope.mark_running("today", "next")
                    raise RuntimeError("business failure")

            result = status.read_train_status(
                status.status_path_for_lock(lock)
            )
            self.assertEqual(result["state"], "failed")
            self.assertEqual(result["phase"], "failed")
            self.assertIn("business failure", result["error"])

    def test_dry_run_does_not_write(self):
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")

            with status.train_status_scope(lock, dry_run=True) as scope:
                scope.mark_running("today", "next")
                scope.mark_finished(
                    state="promoted",
                    phase="completed",
                )

            self.assertIsNone(
                status.read_train_status(
                    status.status_path_for_lock(lock)
                )
            )

    def test_no_mark_running_does_not_write(self):
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")

            with status.train_status_scope(lock):
                pass

            self.assertIsNone(
                status.read_train_status(
                    status.status_path_for_lock(lock)
                )
            )

    def test_unfinished_scope_does_not_overwrite_running(self):
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")

            with status.train_status_scope(lock) as scope:
                scope.mark_running("today", "next")

            result = status.read_train_status(
                status.status_path_for_lock(lock)
            )
            self.assertEqual(result["state"], "running")


class RunPreflightLockTests(unittest.TestCase):

    def run_with_lock_branch(self, lock_branch):
        protection = {"lock_branch": lock_branch}

        with (
            mock.patch.object(
                release_train,
                "daily_release_branches",
                return_value=("release/2026-12-05", "release/2026-12-06"),
            ),
            mock.patch.object(
                release_train,
                "daily_release_tag",
                return_value="v2026.12.05",
            ),
            mock.patch.object(
                release_train_status,
                "_gh_optional",
                side_effect=[None, protection],
            ),
            mock.patch.object(
                release_train_status,
                "_gh_api",
                return_value=[],
            ),
        ):
            return release_train_status.run_preflight(
                "oahcom/AiMemoryBrainArchitecture",
                lock_file="/nonexistent/release-train.lock",
                status_file="/nonexistent/status.json",
                now=None,
            )

    def test_lock_branch_enabled_false_is_open(self):
        result = self.run_with_lock_branch({"enabled": False})
        self.assertEqual(
            result["train_status"],
            "OPEN_FOR_INTEGRATION",
        )
        self.assertEqual(
            result["active_integration_branch"],
            "release/2026-12-05",
        )

    def test_lock_branch_enabled_true_is_locked(self):
        result = self.run_with_lock_branch({"enabled": True})
        self.assertEqual(
            result["train_status"],
            "LOCKED_UNEXPECTED",
        )
        self.assertIsNone(result["active_integration_branch"])

    def test_boolean_lock_branch_is_supported(self):
        result = self.run_with_lock_branch(False)
        self.assertEqual(
            result["train_status"],
            "OPEN_FOR_INTEGRATION",
        )

    def run_with_status_paths(
        self,
        lock_file,
        status_file=None,
        local_status=None,
        fallback_status=None,
    ):
        with (
            mock.patch.object(
                release_train,
                "daily_release_branches",
                return_value=("release/2026-12-05", "release/2026-12-06"),
            ),
            mock.patch.object(
                release_train,
                "daily_release_tag",
                return_value="v2026.12.05",
            ),
            mock.patch.object(
                release_train_status,
                "_gh_optional",
                side_effect=[None, {"lock_branch": {"enabled": False}}],
            ),
            mock.patch.object(
                release_train_status,
                "_gh_api",
                return_value=[],
            ),
            mock.patch.object(
                release_train_status,
                "read_train_status",
                side_effect=[local_status, fallback_status],
            ) as read_status,
        ):
            result = release_train_status.run_preflight(
                "oahcom/AiMemoryBrainArchitecture",
                lock_file=lock_file,
                status_file=status_file,
            )
        return result, read_status

    def test_default_status_fallback_records_actual_path(self):
        fallback = {"state": "running"}
        result, read_status = self.run_with_status_paths(
            "/var/lib/aimba/release-train.lock",
            fallback_status=fallback,
        )
        self.assertEqual(
            read_status.call_args_list,
            [
                mock.call(Path("/var/lib/aimba/status.json")),
                mock.call(Path(release_train_status.DEFAULT_STATUS_FILE)),
            ],
        )
        self.assertEqual(result["local_status"], fallback)
        self.assertEqual(
            result["status_file"],
            str(Path(release_train_status.DEFAULT_STATUS_FILE)),
        )

    def test_explicit_status_file_does_not_fall_back(self):
        explicit = Path("/tmp/custom/status.json")
        result, read_status = self.run_with_status_paths(
            "/var/lib/aimba/release-train.lock",
            status_file=str(explicit),
            local_status=None,
            fallback_status={"state": "running"},
        )
        read_status.assert_called_once_with(explicit)
        self.assertIsNone(result["local_status"])
        self.assertEqual(result["status_file"], str(explicit))

    def test_lock_status_path_takes_priority_over_default(self):
        lock_path = Path("/tmp/custom/status.json")
        local = {"state": "running"}
        result, read_status = self.run_with_status_paths(
            "/tmp/custom/release-train.lock",
            local_status=local,
        )
        read_status.assert_called_once_with(lock_path)
        self.assertEqual(result["local_status"], local)
        self.assertEqual(result["status_file"], str(lock_path))


    def test_historical_staging_ref_does_not_trigger_running(self):
        with (
            mock.patch.object(
                release_train,
                "daily_release_branches",
                return_value=("release/2026-12-05", "release/2026-12-06"),
            ),
            mock.patch.object(
                release_train,
                "daily_release_tag",
                return_value="v2026.12.05",
            ),
            mock.patch.object(
                status,
                "_gh_optional",
                side_effect=[None, {"lock_branch": {"enabled": False}}],
            ),
            mock.patch.object(
                status,
                "_gh_api",
                return_value=[
                    {"ref": "refs/heads/release-staging/2026-11-01"}
                ],
            ),
        ):
            result = status.run_preflight(
                "oahcom/AiMemoryBrainArchitecture",
                status_file="/nonexistent/status.json",
            )

        self.assertNotEqual(result["train_status"], "TRAIN_RUNNING")

    def test_today_and_next_staging_refs_trigger_running(self):
        for branch in ("2026-12-05", "2026-12-06"):
            with self.subTest(branch=branch):
                with (
                    mock.patch.object(
                        release_train,
                        "daily_release_branches",
                        return_value=("release/2026-12-05", "release/2026-12-06"),
                    ),
                    mock.patch.object(
                        release_train,
                        "daily_release_tag",
                        return_value="v2026.12.05",
                    ),
                    mock.patch.object(
                        status,
                        "_gh_optional",
                        side_effect=[None, {"lock_branch": {"enabled": False}}],
                    ),
                    mock.patch.object(
                        status,
                        "_gh_api",
                        return_value=[
                            {"ref": f"refs/heads/release-staging/{branch}"}
                        ],
                    ),
                ):
                    result = status.run_preflight(
                        "oahcom/AiMemoryBrainArchitecture",
                        status_file="/nonexistent/status.json",
                    )

                self.assertEqual(result["train_status"], "TRAIN_RUNNING")


class MainPreflightTests(unittest.TestCase):

    def invoke(self, result, argv):
        output = []

        with (
            mock.patch.object(
                release_train_status,
                "run_preflight",
                return_value=result,
            ),
            mock.patch(
                "builtins.print",
                side_effect=lambda value: output.append(value),
            ),
        ):
            code = release_train.main(argv)

        return code, output

    def test_paginated_comments_and_check_runs_are_merged(self):
        checks = green_checks()
        pages = [
            [{"body": "older comment"}],
            [{"body": good_evidence()}],
        ]
        check_pages = [
            {"check_runs": checks[:3]},
            {"check_runs": checks[3:]},
        ]

        with (
            mock.patch.object(
                release_train,
                "daily_release_branches",
                return_value=("release/2026-12-05", "release/2026-12-06"),
            ),
            mock.patch.object(
                release_train,
                "daily_release_tag",
                return_value="v2026.12.05",
            ),
            mock.patch.object(
                status,
                "_gh_optional",
                side_effect=[None, {"lock_branch": {"enabled": False}}],
            ),
            mock.patch.object(
                status,
                "_gh_api",
                side_effect=[
                    [],
                    {
                        "number": 42,
                        "head": {"sha": HEAD},
                        "base": {"ref": "release/2026-12-05"},
                        "state": "open",
                        "draft": False,
                        "labels": [],
                    },
                    pages,
                    check_pages,
                ],
            ) as api,
        ):
            result = status.run_preflight(
                "oahcom/AiMemoryBrainArchitecture",
                pr_number=42,
                lock_file="/nonexistent/release-train.lock",
                status_file="/nonexistent/status.json",
            )

        self.assertTrue(result["eligible"], result["boarding"])
        self.assertEqual(result["boarding"]["checks_status"], "SUCCESS")
        self.assertEqual(api.call_args_list[2][1], {"paginate": True})
        self.assertEqual(api.call_args_list[3][1], {"paginate": True})


    def test_preflight_without_pr_returns_zero(self):
        code, output = self.invoke(
            {"train_status": "OPEN_FOR_INTEGRATION"},
            [
                "--preflight",
                "--repo",
                "oahcom/AiMemoryBrainArchitecture",
            ],
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(output), 1)
        self.assertEqual(
            json.loads(output[0])["train_status"],
            "OPEN_FOR_INTEGRATION",
        )

    def test_preflight_exception_returns_redacted_json_and_one(self):
        output = []
        with (
            mock.patch.object(
                status,
                "run_preflight",
                side_effect=RuntimeError(
                    "request failed GH_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
                ),
            ),
            mock.patch(
                "builtins.print",
                side_effect=lambda value: output.append(value),
            ),
        ):
            code = release_train.main(["--preflight"])

        self.assertEqual(code, 1)
        self.assertEqual(len(output), 1)
        self.assertEqual(
            json.loads(output[0]),
            {"error": "request failed [REDACTED]"},
        )

    def test_preflight_eligible_pr_returns_zero(self):
        code, output = self.invoke(
            {"eligible": True, "boarding": {"eligible": True}},
            ["--preflight", "--pr", "42"],
        )
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(output[0])["eligible"])

    def test_preflight_blocked_pr_returns_one(self):
        code, output = self.invoke(
            {"eligible": False, "boarding": {"eligible": False}},
            ["--preflight", "--pr", "42"],
        )
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(output[0])["eligible"])

    def test_preflight_forwards_status_file_and_lock_file(self):
        with mock.patch.object(
            release_train_status,
            "run_preflight",
            return_value={"train_status": "OPEN_FOR_INTEGRATION"},
        ) as run:
            with mock.patch("builtins.print"):
                code = release_train.main([
                    "--preflight",
                    "--lock-file", "/tmp/custom/train.lock",
                    "--status-file", "/tmp/custom/public.json",
                ])

        self.assertEqual(code, 0)
        run.assert_called_once_with(
            "oahcom/AiMemoryBrainArchitecture",
            pr_number=None,
            lock_file="/tmp/custom/train.lock",
            status_file="/tmp/custom/public.json",
        )


class ReleaseTrainStatusFileForwardingTests(unittest.TestCase):

    def test_run_release_train_forwards_status_file_to_scope(self):
        fd_context = mock.MagicMock()
        fd_context.__enter__.return_value = mock.MagicMock()
        scope_context = mock.MagicMock()

        with (
            mock.patch.object(
                release_train,
                "_open_lock_file",
                return_value=123,
            ),
            mock.patch.object(
                release_train.os,
                "fdopen",
                return_value=fd_context,
            ),
            mock.patch.object(
                release_train_status,
                "train_status_scope",
                return_value=scope_context,
            ) as scope,
            mock.patch.object(
                release_train,
                "_acquire_flock_with_retry",
                side_effect=RuntimeError(
                    "Another release train is already running"
                ),
            ) as acquire_lock,
        ):
            with self.assertRaisesRegex(
                RuntimeError, "Another release train is already running"
            ):
                release_train.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    status_file="/tmp/custom/public.json",
                )

        scope.assert_called_once_with(
            release_train.DEFAULT_LOCK_FILE,
            dry_run=False,
            status_file="/tmp/custom/public.json",
        )
        acquire_lock.assert_called_once_with(
            mock.ANY,
            lock_file=release_train.DEFAULT_LOCK_FILE,
            timeout_seconds=30.0,
        )


class ReleaseTrainBoardingPidOverflowTests(unittest.TestCase):

    def test_classify_train_state_handles_overflow_pid(self):
        import release_train_boarding_eval

        self.assertIs(
            status.classify_train_state,
            release_train_boarding_eval.classify_train_state,
        )
        res = status.classify_train_state(
            today_branch="release/2026-12-10",
            next_branch="release/2026-12-11",
            today_branch_locked=False,
            staging_branch_active=False,
            local_status={
                "state": "running",
                "pid": 10**100,
                "updated_at": "2026-12-10T00:00:00Z",
            },
            now=dt.datetime(2026, 12, 10, 0, 1, tzinfo=dt.timezone.utc),
        )
        self.assertEqual(res["train_status"], "TRAIN_RUNNING")
        self.assertIsNone(res["active_integration_branch"])

    def test_classify_train_state_rejects_bool_and_string_pid(self):
        for bad_pid in (True, "1"):
            with self.subTest(pid=bad_pid):
                res = status.classify_train_state(
                    today_branch="release/2026-12-10",
                    next_branch="release/2026-12-11",
                    today_branch_locked=False,
                    staging_branch_active=False,
                    local_status={
                        "state": "running",
                        "pid": bad_pid,
                        "updated_at": "2026-12-10T00:00:00Z",
                    },
                    now=dt.datetime(2026, 12, 10, 0, 1, tzinfo=dt.timezone.utc),
                )
                self.assertEqual(res["train_status"], "OPEN_FOR_INTEGRATION")
                self.assertEqual(res["active_integration_branch"], "release/2026-12-10")


if __name__ == "__main__":
    unittest.main()
