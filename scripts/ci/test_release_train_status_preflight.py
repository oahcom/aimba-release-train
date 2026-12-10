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


if __name__ == "__main__":
    unittest.main()
