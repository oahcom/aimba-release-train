#!/usr/bin/env python3
"""Unit tests for public release-train status file I/O and lifecycle scope."""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import release_train_status as status

HEAD = "a" * 40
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
