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
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import release_train
import release_train_status as status
from _test_release_train_status_helpers import (
    HEAD,
    REQUIRED,
    REVIEWER_1,
    REVIEWER_2,
    WORKER,
    good_evidence,
    good_pr,
    good_train,
    green_checks,
)

release_train_status = status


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


if __name__ == "__main__":
    unittest.main()
